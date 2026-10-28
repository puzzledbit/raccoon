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
            Box::new(SystemRemover)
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
        let policy = self.policy()?;
        let remover = self.remover();
        let journal = self.journal();
        let pending = self.pending();
        let applier = Applier {
            env: &self.env,
            catalog: &self.catalog,
            policy: &policy,
            remover: remover.as_ref(),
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
        let remover = self.remover();
        Ok(restore::restore(
            &self.journal(),
            remover.as_ref(),
            op_id,
            actor,
            now,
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
}
