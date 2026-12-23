//! A loaded configuration plus the operations every frontend (CLI, TUI,
//! MCP, web) shares. Human-only operations check the actor here, so a
//! frontend cannot forget to.

use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;

use crate::config::{Action, Config, ConfigError, Decisions, Remembered};
use crate::env::Env;
use crate::exec::{Actor, Applier, ApplyError, ApplyReport};
use crate::journal::{Journal, OutcomeKind};
use crate::pending::{PendingEntry, PendingStore};
use crate::plan::{Plan, PlanError, Selection};
use crate::policy::{Decided, Policy};
use crate::protect;
use crate::remove::{PrivateTrash, Remover, SystemRemover};
use crate::restore::{self, RestoreError, RestoreReport};
use crate::rules::Catalog;
use crate::scan::{self, Item, ScanOptions, ScanReport};

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("{0} requires a human; agents cannot do this")]
    NotHuman(&'static str),
    #[error("no pending item with id {0}")]
    UnknownPending(String),
    #[error(transparent)]
    Config(#[from] ConfigError),
    #[error(transparent)]
    Plan(#[from] PlanError),
    #[error(transparent)]
    Apply(#[from] ApplyError),
    #[error(transparent)]
    Restore(#[from] RestoreError),
    #[error("pending queue: {0}")]
    Pending(std::io::Error),
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Count {
    pub count: usize,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Totals {
    pub bytes: u64,
    pub by_action: BTreeMap<Action, Count>,
}

impl Totals {
    pub fn of(items: &[Decided<'_>]) -> Self {
        let mut totals = Self::default();
        for d in items {
            totals.bytes += d.item.bytes;
            let c = totals.by_action.entry(d.action).or_default();
            c.count += 1;
            c.bytes += d.item.bytes;
        }
        totals
    }
}

/// Result of a human approving queued items.
#[derive(Debug, Clone, Serialize)]
pub struct ApproveReport {
    pub apply: ApplyReport,
    /// Ids removed from the queue without being removed from disk: the
    /// policy now refuses them, or they changed or vanished since they were
    /// queued (a new scan re-queues them if still relevant).
    pub dropped: Vec<String>,
    /// Ids whose removal failed; still queued.
    pub kept: Vec<String>,
}

#[derive(Debug)]
pub struct Session {
    pub env: Env,
    pub config: Config,
    pub decisions: Decisions,
    pub catalog: Catalog,
}

impl Session {
    pub fn load(env: Env) -> Result<Self, ConfigError> {
        let config = Config::load(&env)?;
        let decisions = Decisions::load(&env)?;
        let catalog = Catalog::new(env.platform, &config.rules);
        Ok(Self {
            env,
            config,
            decisions,
            catalog,
        })
    }

    pub fn policy(&self) -> Result<Policy<'_>, ConfigError> {
        Policy::new(&self.env, &self.config, &self.decisions)
    }

    pub fn journal(&self) -> Journal {
        Journal::new(&self.env.journal_file())
    }

    pub fn pending(&self) -> PendingStore {
        PendingStore::new(&self.env)
    }

    /// The system trash, or raccoon's private trash in isolated mode.
    pub fn remover(&self) -> Box<dyn Remover> {
        if self.env.isolated {
            Box::new(PrivateTrash::new(&self.env.private_trash_dir()))
        } else {
            Box::new(SystemRemover::new(&self.env.home))
        }
    }

    pub fn scan(&self, opts: &ScanOptions) -> ScanReport {
        scan::scan(&self.env, &self.catalog, opts)
    }

    pub fn apply(
        &self,
        plan: &Plan,
        actor: &Actor,
        dry_run: bool,
        now: i64,
    ) -> Result<ApplyReport, SessionError> {
        let remover = self.remover();
        self.apply_with_remover(plan, actor, dry_run, now, remover.as_ref())
    }

    pub(crate) fn apply_with_remover(
        &self,
        plan: &Plan,
        actor: &Actor,
        dry_run: bool,
        now: i64,
        remover: &dyn Remover,
    ) -> Result<ApplyReport, SessionError> {
        let policy = self.policy()?;
        let journal = self.journal();
        let pending = self.pending();
        let applier = Applier {
            env: &self.env,
            catalog: &self.catalog,
            policy: &policy,
            remover,
            journal: &journal,
            pending: &pending,
            now,
        };
        Ok(applier.apply(plan, actor, dry_run)?)
    }

    /// The queued entries with exactly these ids. Unknown ids are an error.
    ///
    /// Callers pass the ids the human actually saw and confirmed; there is
    /// deliberately no "everything" variant, so entries an agent queues while
    /// the human is deciding are never approved unseen.
    fn select_pending(&self, ids: &[String]) -> Result<Vec<PendingEntry>, SessionError> {
        let queue = self.pending().load().map_err(SessionError::Pending)?;
        if let Some(missing) = ids
            .iter()
            .find(|id| !queue.entries.iter().any(|e| &e.item.id == *id))
        {
            return Err(SessionError::UnknownPending(missing.clone()));
        }
        Ok(queue
            .entries
            .into_iter()
            .filter(|e| ids.contains(&e.item.id))
            .collect())
    }

    /// A human approves queued items: they are applied with human authority.
    /// Only items whose removal failed stay queued.
    pub fn approve_pending(
        &mut self,
        ids: &[String],
        remember: bool,
        actor: &Actor,
        now: i64,
    ) -> Result<ApproveReport, SessionError> {
        if !actor.is_human() {
            return Err(SessionError::NotHuman("approving pending items"));
        }
        let chosen = self.select_pending(ids)?;
        if remember {
            for e in &chosen {
                self.decisions.set(&e.item.path, Some(Remembered::Always));
            }
            self.decisions.save(&self.env)?;
        }
        let items: Vec<Item> = chosen.iter().map(|e| e.item.clone()).collect();
        let plan = Plan::build(
            &self.env,
            &self.config,
            &self.policy()?,
            &items,
            &Selection::All,
            now,
        )?;
        let apply = self.apply(&plan, actor, false, now)?;

        let kept = apply.ids(OutcomeKind::Failed);
        let done: Vec<String> = chosen
            .iter()
            .map(|e| e.item.id.clone())
            .filter(|id| !kept.contains(id))
            .collect();
        self.pending()
            .take(Some(&done))
            .map_err(SessionError::Pending)?;
        let removed: Vec<&String> = apply
            .results
            .iter()
            .filter(|r| r.outcome.removed())
            .map(|r| &r.item_id)
            .collect();
        let dropped = done
            .into_iter()
            .filter(|id| !removed.contains(&id))
            .collect();
        Ok(ApproveReport {
            apply,
            dropped,
            kept,
        })
    }

    /// A human drops queued items without removing anything.
    pub fn reject_pending(
        &mut self,
        ids: &[String],
        remember: bool,
        actor: &Actor,
    ) -> Result<Vec<PendingEntry>, SessionError> {
        if !actor.is_human() {
            return Err(SessionError::NotHuman("rejecting pending items"));
        }
        self.select_pending(ids)?;
        let taken = self
            .pending()
            .take(Some(ids))
            .map_err(SessionError::Pending)?;
        if remember {
            for e in &taken {
                self.decisions.set(&e.item.path, Some(Remembered::Never));
            }
            self.decisions.save(&self.env)?;
        }
        Ok(taken)
    }

    /// A human records a per-directory answer for `path`.
    pub fn remember(
        &mut self,
        path: &Path,
        answer: Option<Remembered>,
        actor: &Actor,
    ) -> Result<(), SessionError> {
        if !actor.is_human() {
            return Err(SessionError::NotHuman("changing remembered decisions"));
        }
        self.decisions.set(path, answer);
        Ok(self.decisions.save(&self.env)?)
    }

    pub fn restore(
        &self,
        op_id: Option<&str>,
        actor: &Actor,
        now: i64,
    ) -> Result<RestoreReport, SessionError> {
        if !actor.is_human() {
            return Err(SessionError::NotHuman("restoring trashed items"));
        }
        let remover = self.remover();
        // The original path must still be somewhere raccoon would clean:
        // a known rule, matching the path, and outside every protection.
        let destination_ok = |entry: &crate::journal::Entry| {
            let rule = self
                .catalog
                .get(&entry.rule_id)
                .ok_or_else(|| format!("unknown rule {}", entry.rule_id))?;
            protect::check_rule_static(&self.env, &entry.path, rule).map_err(|r| r.to_string())?;
            // The checks above read the path as text; a symlinked ancestor
            // would send the item somewhere else.
            let parent = entry.path.parent().ok_or("destination has no parent")?;
            match parent.canonicalize() {
                Ok(resolved) if resolved == parent => {}
                Ok(_) => {
                    return Err(format!(
                        "{} goes through a symlink",
                        self.env.display(parent)
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!(
                        "destination parent {} is missing",
                        self.env.display(parent)
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "cannot resolve destination parent {}: {e}",
                        self.env.display(parent)
                    ));
                }
            }
            if rule.matches_path(&self.env, &entry.path) {
                Ok(())
            } else {
                Err(format!(
                    "{} is not a {} location",
                    self.env.display(&entry.path),
                    rule.id
                ))
            }
        };
        Ok(restore::restore(
            &self.journal(),
            remover.as_ref(),
            op_id,
            actor,
            now,
            &destination_ok,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::config::Profile;
    use crate::util;

    fn session() -> (tempfile::TempDir, Session) {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Env::with_home(dir.path()).unwrap();
        env.isolated = true;
        let s = Session::load(env).unwrap();
        (dir, s)
    }

    fn file(s: &Session, rel: &str) {
        let p = s.env.home.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, b"x").unwrap();
    }

    /// Runs an agent apply of everything so the `.venv` ends up queued.
    fn queue_venv(s: &Session) -> String {
        file(s, "api/pyproject.toml");
        file(s, "api/.venv/lib.py");
        let later = util::now() + 7 * 86_400;
        let report = s.scan(&ScanOptions::default());
        let plan = Plan::build(
            &s.env,
            &s.config,
            &s.policy().unwrap(),
            &report.items,
            &Selection::All,
            later,
        )
        .unwrap();
        let applied = s.apply(&plan, &Actor::agent("t"), false, later).unwrap();
        assert_eq!(applied.count(OutcomeKind::NeedsApproval), 1);
        applied.ids(OutcomeKind::NeedsApproval).remove(0)
    }

    #[test]
    fn personal_file_apply_refuses_replacements_modified_files_and_tracked_files() {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::time::{Duration, UNIX_EPOCH};

        for change in ["file", "directory", "symlink", "modified", "tracked"] {
            let (_d, s) = session();
            let path = s.env.home.join("Downloads/video.mp4");
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, vec![42; 10 * 1024 * 1024]).unwrap();
            let later = util::now() + 7 * 86_400;
            let scan = s.scan(&ScanOptions::default());
            let mut plan = Plan::build(
                &s.env,
                &s.config,
                &s.policy().unwrap(),
                &scan.items,
                &Selection::All,
                later,
            )
            .unwrap();
            let expected = match change {
                "file" | "directory" | "symlink" => {
                    let old = path.with_extension("previous");
                    fs::rename(&path, &old).unwrap();
                    match change {
                        "file" => fs::write(&path, b"replacement").unwrap(),
                        "directory" => {
                            fs::create_dir(&path).unwrap();
                            // Even a forged identity cannot make a file rule remove a directory.
                            plan.items[0].item.identity = scan::Identity::of(&path).unwrap();
                        }
                        _ => symlink(&old, &path).unwrap(),
                    }
                    if change == "symlink" || change == "directory" {
                        OutcomeKind::Refused
                    } else {
                        OutcomeKind::ChangedSincePlan
                    }
                }
                "modified" => {
                    let mtime = u64::try_from(plan.items[0].item.identity.mtime + 1).unwrap();
                    fs::File::open(&path)
                        .unwrap()
                        .set_modified(UNIX_EPOCH + Duration::from_secs(mtime))
                        .unwrap();
                    OutcomeKind::ChangedSincePlan
                }
                _ => {
                    assert!(
                        Command::new("git")
                            .args(["init", "--quiet"])
                            .arg(&s.env.home)
                            .status()
                            .unwrap()
                            .success()
                    );
                    assert!(
                        Command::new("git")
                            .arg("-C")
                            .arg(&s.env.home)
                            .args(["add", "--", "Downloads/video.mp4"])
                            .status()
                            .unwrap()
                            .success()
                    );
                    assert_eq!(s.scan(&ScanOptions::default()).items, []);
                    OutcomeKind::Refused
                }
            };
            let result = s.apply(&plan, &Actor::Human, false, later).unwrap();
            assert_eq!(result.count(expected), 1, "{change}: {result:?}");
            assert!(fs::symlink_metadata(&path).is_ok());
        }
    }

    #[test]
    fn personal_files_require_human_approval_use_trash_and_restore() {
        use crate::config::{PathOverride, RemoveMode};
        use crate::rules::{Category, Risk};

        let (_d, mut s) = session();
        let path = s.env.home.join("Downloads/video.mp4");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![42; 10 * 1024 * 1024]).unwrap();
        s.config.policy.profile = Profile::PerDirectory;
        s.config.policy.paths.push(PathOverride {
            glob: "**".to_owned(),
            action: Action::Auto,
        });
        s.config.delete.default = RemoveMode::Delete;
        s.decisions.set(&path, Some(Remembered::Always));
        let later = util::now() + 7 * 86_400;
        let report = s.scan(&ScanOptions::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].category, Category::Videos);
        assert_eq!(report.items[0].risk, Risk::Review);
        assert_eq!(
            s.policy().unwrap().decide(&report.items[0], later).action,
            Action::Ask
        );
        let auto = Plan::build(
            &s.env,
            &s.config,
            &s.policy().unwrap(),
            &report.items,
            &Selection::Auto,
            later,
        )
        .unwrap();
        assert_eq!(auto.items, []);
        let mut plan = Plan::build(
            &s.env,
            &s.config,
            &s.policy().unwrap(),
            &report.items,
            &Selection::All,
            later,
        )
        .unwrap();
        assert_eq!(plan.items[0].mode, RemoveMode::Trash);
        // Even an edited plan cannot turn a personal file into a permanent delete.
        plan.items[0].mode = RemoveMode::Delete;
        let queued = s.apply(&plan, &Actor::agent("test"), false, later).unwrap();
        assert_eq!(queued.count(OutcomeKind::NeedsApproval), 1);
        assert!(path.exists());
        let ids = queued.ids(OutcomeKind::NeedsApproval);
        let approved = s
            .approve_pending(&ids, false, &Actor::Human, later)
            .unwrap();
        assert_eq!(
            approved.apply.count(OutcomeKind::Trashed),
            1,
            "{approved:?}"
        );
        assert!(!path.exists());
        let restored = s.restore(None, &Actor::Human, later).unwrap();
        assert_eq!(
            restored.results[0].outcome,
            crate::restore::RestoreOutcome::Restored
        );
        assert_eq!(fs::metadata(&path).unwrap().len(), 10 * 1024 * 1024);
    }

    #[test]
    fn agents_cannot_approve_reject_or_remember() {
        let (_d, mut s) = session();
        let id = queue_venv(&s);
        let agent = Actor::agent("t");
        let ids = [id];
        assert!(matches!(
            s.approve_pending(&ids, false, &agent, 0),
            Err(SessionError::NotHuman(_))
        ));
        assert!(matches!(
            s.reject_pending(&ids, true, &agent),
            Err(SessionError::NotHuman(_))
        ));
        let path = s.env.home.join("api/.venv");
        assert!(matches!(
            s.remember(&path, Some(Remembered::Always), &agent),
            Err(SessionError::NotHuman(_))
        ));
        assert_eq!(s.pending().load().unwrap().entries.len(), 1);
        assert_eq!(s.decisions, Decisions::default());
    }

    #[test]
    fn human_approval_trashes_privately_and_clears_queue() {
        let (_d, mut s) = session();
        let id = queue_venv(&s);
        let report = s
            .approve_pending(&[id], false, &Actor::Human, util::now() + 7 * 86_400)
            .unwrap();
        assert_eq!(report.apply.count(OutcomeKind::Trashed), 1);
        assert!(!s.env.home.join("api/.venv").exists());
        assert_eq!(fs::read_dir(s.env.private_trash_dir()).unwrap().count(), 1);
        assert_eq!(s.pending().load().unwrap().entries, []);

        let restored = s.restore(None, &Actor::Human, 0).unwrap();
        assert_eq!(restored.results.len(), 1);
        assert!(s.env.home.join("api/.venv/lib.py").exists());
    }

    #[test]
    fn changed_items_leave_the_queue_and_unknown_ids_error() {
        let (_d, mut s) = session();
        let id = queue_venv(&s);
        fs::remove_dir_all(s.env.home.join("api/.venv")).unwrap();
        fs::create_dir(s.env.home.join("api/.venv")).unwrap();
        let report = s
            .approve_pending(
                std::slice::from_ref(&id),
                false,
                &Actor::Human,
                util::now() + 7 * 86_400,
            )
            .unwrap();
        assert_eq!(report.dropped, vec![id]);
        assert_eq!(s.pending().load().unwrap().entries, []);
        assert!(matches!(
            s.reject_pending(&["nope".to_owned()], false, &Actor::Human),
            Err(SessionError::UnknownPending(_))
        ));
    }

    #[test]
    fn reject_with_remember_stores_never() {
        let (_d, mut s) = session();
        queue_venv(&s);
        let id = s.pending().load().unwrap().entries[0].item.id.clone();
        let taken = s.reject_pending(&[id], true, &Actor::Human).unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(
            s.decisions.get(&taken[0].item.path),
            Some(Remembered::Never)
        );
        assert_eq!(s.config.policy.profile, Profile::Auto);
    }

    #[test]
    fn approval_covers_only_the_confirmed_ids() {
        let (_d, mut s) = session();
        let first = queue_venv(&s);
        // Another item is queued after the human looked at the list.
        file(&s, "ml/requirements.txt");
        file(&s, "ml/venv/lib.py");
        let later = util::now() + 7 * 86_400;
        let report = s.scan(&ScanOptions::default());
        let plan = Plan::build(
            &s.env,
            &s.config,
            &s.policy().unwrap(),
            &report.items,
            &Selection::All,
            later,
        )
        .unwrap();
        s.apply(&plan, &Actor::agent("t"), false, later).unwrap();
        assert_eq!(s.pending().load().unwrap().entries.len(), 2);

        s.approve_pending(&[first], false, &Actor::Human, later)
            .unwrap();
        assert!(s.env.home.join("ml/venv").exists());
        let left = s.pending().load().unwrap().entries;
        assert_eq!(left.len(), 1);
        assert!(left[0].item.path.ends_with("ml/venv"));
        assert_ne!(left[0].reason, "");
    }

    /// Documents only a human can produce (approve, reject, restore) match
    /// the published schema; the CLI prints these bodies unchanged.
    #[test]
    fn human_only_documents_match_the_schema() {
        use crate::schema::check;
        use serde_json::json;

        let (_d, mut s) = session();
        let id = queue_venv(&s);
        let later = util::now() + 7 * 86_400;
        let approved = s
            .approve_pending(&[id], false, &Actor::Human, later)
            .unwrap();
        check("pending_approve", serde_json::to_value(&approved).unwrap());
        let restored = s.restore(None, &Actor::Human, later).unwrap();
        check("restore", serde_json::to_value(&restored).unwrap());

        queue_venv(&s);
        let id = s.pending().load().unwrap().entries[0].item.id.clone();
        let rejected = s.reject_pending(&[id], false, &Actor::Human).unwrap();
        check("pending_reject", json!({ "rejected": rejected }));
        check(
            "history",
            json!({ "operations": crate::journal::operations(&s.journal().read().unwrap().entries), "skipped_lines": 0 }),
        );
    }

    #[test]
    fn restore_is_human_only_and_vets_destinations() {
        let (_d, s) = session();
        assert!(matches!(
            s.restore(None, &Actor::agent("t"), 0),
            Err(SessionError::NotHuman(_))
        ));
        assert!(matches!(
            s.restore(None, &Actor::Human, 0),
            Err(SessionError::Restore(crate::restore::RestoreError::Nothing))
        ));

        // A journal entry crafted to put a trashed file somewhere raccoon
        // never cleans is refused.
        let trash = s.env.private_trash_dir();
        fs::create_dir_all(&trash).unwrap();
        let payload = trash.join("payload");
        fs::write(&payload, b"x").unwrap();
        let target = s.env.home.join("Library/LaunchAgents/evil.plist");
        s.journal()
            .append(&crate::journal::Entry {
                op_id: "op".to_owned(),
                at: 1,
                actor: Actor::Human,
                item_id: "i".to_owned(),
                path: target.clone(),
                rule_id: "node-modules".to_owned(),
                risk: crate::rules::Risk::Regenerable,
                bytes: 1,
                outcome: crate::journal::Outcome::Trashed {
                    trash_path: Some(payload.clone()),
                },
            })
            .unwrap();
        let report = s.restore(Some("op"), &Actor::Human, 2).unwrap();
        assert!(matches!(
            report.results[0].outcome,
            crate::restore::RestoreOutcome::NotRestorable { .. }
        ));
        assert!(payload.exists() && !target.exists());
    }

    #[test]
    fn restore_reports_a_missing_parent_and_can_retry() {
        for parent in ["proj", "proj/nested"] {
            let (_dir, s) = session();
            let target = s.env.home.join(parent).join("node_modules");
            let payload = record_trashed_node_modules(&s, &target);

            let report = s.restore(Some("op"), &Actor::Human, 2).unwrap();
            assert_eq!(
                report.results[0].outcome,
                crate::restore::RestoreOutcome::NotRestorable {
                    reason: format!("destination parent ~/{parent} is missing"),
                }
            );
            assert!(payload.exists());
            assert!(!s.env.home.join("proj").exists());
            assert_eq!(s.journal().read().unwrap().entries.len(), 1);

            let parent = target.parent().unwrap();
            fs::create_dir_all(parent).unwrap();
            fs::write(parent.join("package.json"), b"{}").unwrap();
            let report = s.restore(Some("op"), &Actor::Human, 3).unwrap();
            assert_eq!(
                report.results[0].outcome,
                crate::restore::RestoreOutcome::Restored
            );
            assert!(target.is_dir() && !payload.exists());
            assert_eq!(s.journal().read().unwrap().entries.len(), 2);
        }
    }

    #[test]
    fn restore_refuses_unresolvable_destination_parents() {
        let (_dir, s) = session();
        let component = s.env.home.join("proj");
        let target = component.join("nested/node_modules");
        let payload = record_trashed_node_modules(&s, &target);
        std::os::unix::fs::symlink(s.env.home.join("missing"), &component).unwrap();
        let report = s.restore(Some("op"), &Actor::Human, 2).unwrap();
        assert_eq!(
            report.results[0].outcome,
            crate::restore::RestoreOutcome::NotRestorable {
                reason: "destination parent ~/proj/nested is missing".to_owned(),
            }
        );
        assert!(payload.exists());

        fs::remove_file(&component).unwrap();
        fs::write(&component, b"x").unwrap();
        let report = s.restore(Some("op"), &Actor::Human, 3).unwrap();
        assert!(
            matches!(
                &report.results[0].outcome,
                crate::restore::RestoreOutcome::NotRestorable { reason }
                    if reason.starts_with("cannot resolve destination parent ~/proj/nested:")
            ),
            "{report:?}"
        );
        assert!(payload.exists());
        assert_eq!(s.journal().read().unwrap().entries.len(), 1);
    }

    fn record_trashed_node_modules(s: &Session, target: &std::path::Path) -> std::path::PathBuf {
        let payload = s.env.private_trash_dir().join("payload");
        fs::create_dir_all(&payload).unwrap();
        s.journal()
            .append(&crate::journal::Entry {
                op_id: "op".to_owned(),
                at: 1,
                actor: Actor::Human,
                item_id: "i".to_owned(),
                path: target.to_path_buf(),
                rule_id: "node-modules".to_owned(),
                risk: crate::rules::Risk::Regenerable,
                bytes: 1,
                outcome: crate::journal::Outcome::Trashed {
                    trash_path: Some(payload.clone()),
                },
            })
            .unwrap();
        payload
    }

    #[test]
    fn restore_refuses_destinations_behind_a_symlinked_folder() {
        let (_d, s) = session();
        let home = &s.env.home;
        let payload = record_trashed_node_modules(&s, &home.join("proj/link/node_modules"));
        // ~/proj/link -> ~/.ssh, with a planted marker so the path matches
        // the node-modules rule textually.
        fs::create_dir_all(home.join(".ssh")).unwrap();
        fs::write(home.join(".ssh/package.json"), b"{}").unwrap();
        fs::create_dir_all(home.join("proj")).unwrap();
        std::os::unix::fs::symlink(home.join(".ssh"), home.join("proj/link")).unwrap();
        let report = s.restore(Some("op"), &Actor::Human, 2).unwrap();
        assert!(
            matches!(
                &report.results[0].outcome,
                crate::restore::RestoreOutcome::NotRestorable { reason } if reason.contains("symlink")
            ),
            "{report:?}"
        );
        assert!(payload.exists());
        assert!(!home.join(".ssh/node_modules").exists());
    }
}
