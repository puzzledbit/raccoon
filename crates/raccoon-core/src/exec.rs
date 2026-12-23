//! Applying a plan: re-validate every item, enforce the actor's authority,
//! remove, and journal the outcome.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::{Action, RemoveMode};
use crate::env::Env;
use crate::fsat;
use crate::journal::{Entry, Journal, Outcome, OutcomeKind};
use crate::pending::{PendingEntry, PendingStore};
use crate::plan::{Plan, PlanItem};
use crate::policy::Policy;
use crate::protect::{self, Refusal};
use crate::remove::Remover;
use crate::rules::Catalog;
use crate::scan::{self, Identity, Item};

pub use crate::journal::Actor;

/// Tolerance for directory mtime drift between scan and apply, in seconds.
const MTIME_TOLERANCE: i64 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemResult {
    pub item_id: String,
    pub path: PathBuf,
    pub rule_id: String,
    pub bytes: u64,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    /// `None` for dry runs: nothing was recorded.
    pub op_id: Option<String>,
    pub plan_id: String,
    pub actor: Actor,
    pub dry_run: bool,
    pub results: Vec<ItemResult>,
    /// Legacy processed-byte estimate, including Trash. Not disk space freed.
    pub freed_bytes: u64,
    #[serde(default)]
    pub space: SpaceChange,
    pub counts: BTreeMap<OutcomeKind, usize>,
}

/// File allocation estimates and an independent reading of the home volume.
/// Concurrent activity, snapshots, clones and other volumes affect readings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpaceChange {
    pub deleted_bytes: u64,
    pub trashed_bytes: u64,
    pub available_before: Option<u64>,
    pub available_after: Option<u64>,
}

impl SpaceChange {
    pub fn from_results(results: &[ItemResult], before: Option<u64>, after: Option<u64>) -> Self {
        Self {
            deleted_bytes: results
                .iter()
                .filter(|r| matches!(r.outcome, Outcome::Deleted))
                .map(|r| r.bytes)
                .sum(),
            trashed_bytes: results
                .iter()
                .filter(|r| matches!(r.outcome, Outcome::Trashed { .. }))
                .map(|r| r.bytes)
                .sum(),
            available_before: before,
            available_after: after,
        }
    }
}

impl ApplyReport {
    pub fn count(&self, kind: OutcomeKind) -> usize {
        self.counts.get(&kind).copied().unwrap_or(0)
    }

    pub fn ids(&self, kind: OutcomeKind) -> Vec<String> {
        self.results
            .iter()
            .filter(|r| r.outcome.kind() == kind)
            .map(|r| r.item_id.clone())
            .collect()
    }

    /// The `apply` document includes approval instructions for items that
    /// were queued or would be queued by a real apply.
    pub fn document(&self) -> ApplyDocument<'_> {
        let queued = self.ids(OutcomeKind::NeedsApproval);
        let next = (!queued.is_empty()).then(|| NextStep {
            human_command: approval_command(&queued),
            needs_approval: queued,
            note: if self.dry_run {
                "dry run: nothing was queued. A real apply queues these items for the user, who approves them by running human_command in a terminal"
            } else {
                "these items were not removed; they wait in the queue for the user, who can approve them by running human_command in a terminal (the queue does not expire)"
            },
        });
        ApplyDocument { report: self, next }
    }
}

/// The terminal command a human runs to approve queued items.
pub fn approval_command(ids: &[String]) -> String {
    format!("raccoon pending approve {}", ids.join(" "))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NextStep {
    pub needs_approval: Vec<String>,
    pub human_command: String,
    pub note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ApplyDocument<'a> {
    #[serde(flatten)]
    pub report: &'a ApplyReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next: Option<NextStep>,
}

#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    #[error("cannot write journal: {0}")]
    Journal(std::io::Error),
    #[error("cannot update pending queue: {0}")]
    Pending(std::io::Error),
}

pub struct Applier<'a> {
    pub env: &'a Env,
    pub catalog: &'a Catalog,
    pub policy: &'a Policy<'a>,
    pub remover: &'a dyn Remover,
    pub journal: &'a Journal,
    pub pending: &'a PendingStore,
    pub now: i64,
}

impl std::fmt::Debug for Applier<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Applier")
            .field("now", &self.now)
            .finish_non_exhaustive()
    }
}

impl Applier<'_> {
    /// Applies `plan` as `actor`.
    ///
    /// Plan contents are not trusted. Each item is re-matched against its
    /// rule, re-checked against protections, compared with its recorded
    /// identity, measured again, and re-decided under the current policy.
    /// Risk and removal mode come from the rule, never from the plan. An
    /// agent can only remove items whose decision is `auto`; `ask` items are
    /// queued for a human. Each outcome is journaled before the next item is
    /// touched.
    pub fn apply(
        &self,
        plan: &Plan,
        actor: &Actor,
        dry_run: bool,
    ) -> Result<ApplyReport, ApplyError> {
        let op_id = op_id(&plan.hash, self.now);
        let available_before = (!dry_run)
            .then(|| {
                crate::explore::volume_usage(&self.env.home)
                    .ok()
                    .map(|v| v.available)
            })
            .flatten();
        let mut results = Vec::with_capacity(plan.items.len());
        let mut queued = Vec::new();

        for planned in &plan.items {
            let item = &planned.item;
            let (outcome, measured_bytes) = match self.authorize(planned, actor) {
                Err(outcome) => (outcome, item.bytes),
                Ok((fresh, mode, _target)) if dry_run => (Outcome::DryRun { mode }, fresh.bytes),
                Ok((fresh, mode, _target)) => (self.remove(&fresh, mode), fresh.bytes),
            };
            if let Outcome::NeedsApproval { reason } = &outcome {
                queued.push(PendingEntry {
                    // How the item was shown has no meaning in the queue.
                    item: Item {
                        group: None,
                        ..item.clone()
                    },
                    requested_by: actor.clone(),
                    reason: reason.clone(),
                    requested_at: self.now,
                    plan_id: plan.id.clone(),
                });
            }
            if !dry_run {
                self.journal
                    .append(&Entry {
                        op_id: op_id.clone(),
                        at: self.now,
                        actor: actor.clone(),
                        item_id: item.id.clone(),
                        path: item.path.clone(),
                        rule_id: item.rule_id.clone(),
                        risk: item.risk,
                        bytes: measured_bytes,
                        outcome: outcome.clone(),
                    })
                    .map_err(ApplyError::Journal)?;
            }
            results.push(ItemResult {
                item_id: item.id.clone(),
                path: item.path.clone(),
                rule_id: item.rule_id.clone(),
                bytes: measured_bytes,
                outcome,
            });
        }

        if !dry_run {
            self.pending.add(queued).map_err(ApplyError::Pending)?;
        }
        let mut counts = BTreeMap::new();
        for r in &results {
            *counts.entry(r.outcome.kind()).or_default() += 1;
        }
        Ok(ApplyReport {
            // Nothing is journaled for a dry run or an empty plan.
            op_id: (!dry_run && !results.is_empty()).then_some(op_id),
            plan_id: plan.id.clone(),
            actor: actor.clone(),
            dry_run,
            space: SpaceChange::from_results(
                &results,
                available_before,
                (!dry_run)
                    .then(|| {
                        crate::explore::volume_usage(&self.env.home)
                            .ok()
                            .map(|v| v.available)
                    })
                    .flatten(),
            ),
            freed_bytes: results
                .iter()
                .filter(|r| r.outcome.removed())
                .map(|r| r.bytes)
                .sum(),
            results,
            counts,
        })
    }

    /// Re-validates a plan item and checks that `actor` may remove it.
    /// Returns the freshly measured item and how to remove it.
    fn authorize(
        &self,
        planned: &PlanItem,
        actor: &Actor,
    ) -> Result<(Item, RemoveMode, fsat::Target), Outcome> {
        let item = &planned.item;
        let refused = |reason: String| Outcome::Refused { reason };
        let changed = |detail: &str| Outcome::ChangedSincePlan {
            detail: detail.to_owned(),
        };
        let measure_error = |e: std::io::Error| {
            if fsat::is_replaced(&e) {
                changed(&e.to_string())
            } else {
                Outcome::Failed {
                    error: format!("cannot measure directory: {e}"),
                }
            }
        };

        let rule = self
            .catalog
            .get(&item.rule_id)
            .ok_or_else(|| refused(format!("unknown rule {}", item.rule_id)))?;
        match protect::check_rule(self.env, &item.path, rule) {
            Ok(()) => {}
            Err(Refusal::Missing) => return Err(changed("path no longer exists")),
            Err(r) => return Err(refused(r.to_string())),
        }
        if !rule.matches_path(self.env, &item.path) {
            return Err(refused(format!("path is not a {} item", rule.id)));
        }
        let (target, meta) =
            fsat::Target::open_with_metadata(&item.path, &item.identity).map_err(measure_error)?;
        if rule.is_personal_file() != meta.is_file() {
            return Err(changed("item type no longer matches its rule"));
        }
        let identity = Identity::from_metadata(&meta);
        if rule.is_personal_file() && item.identity != identity {
            return Err(changed("file was replaced or modified after the scan"));
        }
        if !item.identity.same_as(&identity, MTIME_TOLERANCE) {
            return Err(changed("directory was replaced or modified after the scan"));
        }

        // Everything the decision depends on is measured again here, so a
        // stale or edited plan cannot carry old ages, sizes or risk classes.
        let fresh = scan::inspect_open(rule, &item.path, &target, &meta).map_err(measure_error)?;
        if rule.is_personal_file() && fresh.bytes != item.bytes {
            return Err(changed("file size changed after the scan"));
        }
        if !target.still_named().map_err(|e| changed(&e.to_string()))? || !target.is_at(&item.path)
        {
            return Err(changed("directory was replaced during the check"));
        }
        if let Some(crate::git::GitStatus::Unknown { reason }) = fresh.git.as_ref() {
            return Err(Outcome::Failed {
                error: format!("cannot verify Git index: {reason}"),
            });
        }
        let decision = self.policy.decide(&fresh, self.now);
        match (decision.action, actor) {
            (Action::Never, _) => Err(refused(decision.reason().to_owned())),
            (Action::Ask, Actor::Agent { .. }) => Err(Outcome::NeedsApproval {
                reason: decision.reason().to_owned(),
            }),
            (Action::Ask | Action::Auto, _) => {
                let mode = self.mode(planned.mode, &fresh);
                Ok((fresh, mode, target))
            }
        }
    }

    /// The configured mode for the item's risk; a plan can only make it
    /// safer (trash instead of delete), never the other way round.
    fn mode(&self, planned: RemoveMode, fresh: &Item) -> RemoveMode {
        let configured = self.policy.config().remove_mode_for(fresh);
        if planned == RemoveMode::Trash || configured == RemoveMode::Trash {
            RemoveMode::Trash
        } else {
            RemoveMode::Delete
        }
    }

    fn remove(&self, item: &Item, mode: RemoveMode) -> Outcome {
        let result = match mode {
            RemoveMode::Delete => self
                .remover
                .delete(&item.path, &item.identity)
                .map(|()| Outcome::Deleted),
            RemoveMode::Trash => self
                .remover
                .trash(&item.path, &item.identity)
                .map(|trash_path| Outcome::Trashed { trash_path }),
        };
        result.unwrap_or_else(|e| {
            if fsat::is_replaced(&e) {
                // Nothing was removed: the directory at the path is no
                // longer the one that was checked a moment ago.
                Outcome::ChangedSincePlan {
                    detail: e.to_string(),
                }
            } else {
                Outcome::Failed {
                    error: e.to_string(),
                }
            }
        })
    }
}

/// A new id for every call, even for the same plan within one second, so
/// two operations never merge in the journal.
fn op_id(plan_hash: &str, now: i64) -> String {
    static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let mut hasher = Sha256::new();
    hasher.update(plan_hash.as_bytes());
    hasher.update(now.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(call.to_le_bytes());
    hasher.update(nanos.to_le_bytes());
    hex::encode(&hasher.finalize()[..6])
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::*;
    use crate::config::{Config, Decisions, PathOverride};
    use crate::env::Platform;
    use crate::plan::Selection;
    use crate::remove::testing::FakeRemover;
    use crate::scan::{ScanOptions, scan};
    use crate::util;

    struct World {
        _dir: tempfile::TempDir,
        env: Env,
        config: Config,
        decisions: Decisions,
        catalog: Catalog,
        remover: FakeRemover,
        journal: Journal,
        pending: PendingStore,
    }

    impl World {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let env = Env::with_home(dir.path()).unwrap();
            let remover = FakeRemover::new(&env.home.join(".fake-trash"));
            Self {
                journal: Journal::new(&env.journal_file()),
                pending: PendingStore::new(&env),
                catalog: Catalog::new(Platform::current(), &[]),
                config: Config::default(),
                decisions: Decisions::default(),
                remover,
                env,
                _dir: dir,
            }
        }

        fn file(&self, rel: &str) {
            let path = self.env.home.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"data").unwrap();
        }

        fn plan(&self, selection: &Selection, now: i64) -> Plan {
            let policy = Policy::new(&self.env, &self.config, &self.decisions).unwrap();
            let report = scan(&self.env, &self.catalog, &ScanOptions::default());
            Plan::build(
                &self.env,
                &self.config,
                &policy,
                &report.items,
                selection,
                now,
            )
            .unwrap()
        }

        fn apply(&self, plan: &Plan, actor: &Actor, now: i64) -> ApplyReport {
            let policy = Policy::new(&self.env, &self.config, &self.decisions).unwrap();
            Applier {
                env: &self.env,
                catalog: &self.catalog,
                policy: &policy,
                remover: &self.remover,
                journal: &self.journal,
                pending: &self.pending,
                now,
            }
            .apply(plan, actor, false)
            .unwrap()
        }
    }

    fn agent() -> Actor {
        Actor::agent("test")
    }

    /// Far enough after file creation that nothing counts as recent.
    fn later() -> i64 {
        util::now() + 7 * 86_400
    }

    fn fixture_projects(w: &World) {
        w.file("code/app/package.json");
        w.file("code/app/node_modules/dep/index.js");
        w.file("code/api/requirements.txt");
        w.file("code/api/.venv/lib/site.py");
    }

    #[test]
    fn agent_removes_only_auto_items_and_queues_the_rest() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::All, now);
        assert_eq!(plan.items.len(), 2);
        let report = w.apply(&plan, &agent(), now);

        assert_eq!(report.count(OutcomeKind::Deleted), 1, "{report:#?}");
        assert_eq!(report.count(OutcomeKind::NeedsApproval), 1);
        assert!(!w.env.home.join("code/app/node_modules").exists());
        assert!(w.env.home.join("code/api/.venv").exists());

        let queue = w.pending.load().unwrap();
        assert_eq!(queue.entries.len(), 1);
        assert_eq!(queue.entries[0].requested_by, agent());
        assert_eq!(w.journal.read().unwrap().entries.len(), 2);
    }

    #[test]
    fn human_may_remove_ask_items_and_trash_is_used_for_them() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::All, now);
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Deleted), 1);
        assert_eq!(report.count(OutcomeKind::Trashed), 1);
        assert!(!w.env.home.join("code/api/.venv").exists());
        assert_eq!(w.pending.load().unwrap().entries, []);
    }

    #[test]
    fn recently_modified_items_are_not_removed_by_agents() {
        let w = World::new();
        fixture_projects(&w);
        let now = util::now();
        let plan = w.plan(&Selection::All, now);
        let report = w.apply(&plan, &agent(), now);
        assert_eq!(report.count(OutcomeKind::Deleted), 0);
        assert_eq!(report.count(OutcomeKind::NeedsApproval), 2);
    }

    #[test]
    fn policy_change_after_planning_is_enforced() {
        let mut w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        w.config.policy.paths = vec![PathOverride {
            glob: "~/code/**".to_owned(),
            action: Action::Never,
        }];
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Refused), 1);
        assert!(w.env.home.join("code/app/node_modules").exists());
    }

    #[test]
    fn incomplete_measurement_blocks_even_a_human_apply() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        assert_eq!(plan.items.len(), 1);
        let dir = w.env.home.join("code/app/node_modules/dep");
        let permissions = fs::metadata(&dir).unwrap().permissions();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o000)).unwrap();
        // A privileged test runner can still inspect the directory.
        if fs::read_dir(&dir).is_ok() {
            fs::set_permissions(&dir, permissions).unwrap();
            return;
        }
        let report = w.apply(&plan, &Actor::Human, now);
        fs::set_permissions(&dir, permissions).unwrap();
        assert_eq!(report.count(OutcomeKind::Failed), 1, "{report:#?}");
        assert!(dir.join("index.js").exists());
    }

    /// The swap happens after every check, right before the remover runs:
    /// `code/` becomes a symlink to `other/`, which has its own
    /// `app/node_modules`.
    fn swap_parent(path: &std::path::Path) {
        let code = path.parent().unwrap().parent().unwrap();
        let home = code.parent().unwrap();
        fs::rename(code, home.join("code-real")).unwrap();
        fs::create_dir_all(home.join("other/app/node_modules")).unwrap();
        fs::write(home.join("other/app/node_modules/keep"), b"x").unwrap();
        symlink(home.join("other"), code).unwrap();
    }

    #[test]
    fn swap_after_the_checks_is_changed_and_removes_nothing() {
        for mode in [RemoveMode::Delete, RemoveMode::Trash] {
            let w = World::new();
            w.file("code/app/package.json");
            w.file("code/app/node_modules/dep/index.js");
            let now = later();
            let mut plan = w.plan(&Selection::Auto, now);
            assert_eq!(plan.items.len(), 1);
            plan.items[0].mode = mode;
            *w.remover.before.lock().unwrap() = Some(swap_parent);

            let report = w.apply(&plan, &Actor::Human, now);
            assert_eq!(report.count(OutcomeKind::ChangedSincePlan), 1, "{mode:?}");
            let home = &w.env.home;
            assert!(home.join("other/app/node_modules/keep").exists());
            assert!(
                home.join("code-real/app/node_modules/dep/index.js")
                    .exists()
            );
            let journaled = w.journal.read().unwrap();
            assert!(matches!(
                journaled.entries[0].outcome,
                Outcome::ChangedSincePlan { .. }
            ));
        }
    }

    #[test]
    fn swapping_directory_for_symlink_after_plan_is_refused() {
        let w = World::new();
        fixture_projects(&w);
        let victim = tempfile::tempdir().unwrap();
        fs::write(victim.path().join("precious"), b"x").unwrap();
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        let nm = w.env.home.join("code/app/node_modules");
        fs::remove_dir_all(&nm).unwrap();
        symlink(victim.path(), &nm).unwrap();
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Refused), 1, "{report:#?}");
        assert!(victim.path().join("precious").exists());
    }

    #[test]
    fn replaced_directory_is_detected_by_identity() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        let nm = w.env.home.join("code/app/node_modules");
        fs::remove_dir_all(&nm).unwrap();
        fs::create_dir(&nm).unwrap();
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(
            report.count(OutcomeKind::ChangedSincePlan),
            1,
            "{report:#?}"
        );
        assert!(nm.exists());
    }

    #[test]
    fn edited_plan_paths_must_still_match_their_rule() {
        let w = World::new();
        fixture_projects(&w);
        w.file("code/app/src/main.js");
        let now = later();
        let mut plan = w.plan(&Selection::Auto, now);
        // Simulate a forged plan (the hash check is bypassed by building the
        // struct directly): point the item at a source directory.
        let src = w.env.home.join("code/app/src");
        plan.items[0].item.path.clone_from(&src);
        plan.items[0].item.identity = Identity::of(&src).unwrap();
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Refused), 1);
        assert!(src.exists());
    }

    #[test]
    fn git_tracked_artifacts_are_refused_at_apply() {
        let w = World::new();
        w.file("proj/Cargo.toml");
        w.file("proj/target/committed.txt");
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        assert_eq!(plan.items.len(), 1);
        let repo = w.env.home.join("proj");
        let git = |args: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .arg("-C")
                    .arg(&repo)
                    .args(args)
                    .env("GIT_CONFIG_GLOBAL", "/dev/null")
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        };
        git(&["init", "-q"]);
        git(&["add", "target/committed.txt"]);
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Refused), 1, "{report:#?}");
        assert!(repo.join("target/committed.txt").exists());
    }

    #[test]
    fn removal_failures_are_reported_and_journaled() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        *w.remover.fail.lock().unwrap() = Some(std::io::ErrorKind::PermissionDenied);
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Failed), 1);
        assert_eq!(report.freed_bytes, 0);
        let entries = w.journal.read().unwrap().entries;
        assert!(matches!(entries[0].outcome, Outcome::Failed { .. }));
    }

    #[test]
    fn dry_run_changes_nothing() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::All, now);
        let policy = Policy::new(&w.env, &w.config, &w.decisions).unwrap();
        let report = Applier {
            env: &w.env,
            catalog: &w.catalog,
            policy: &policy,
            remover: &w.remover,
            journal: &w.journal,
            pending: &w.pending,
            now,
        }
        .apply(&plan, &agent(), true)
        .unwrap();
        assert_eq!(report.count(OutcomeKind::DryRun), 1);
        assert_eq!(report.count(OutcomeKind::NeedsApproval), 1);
        assert!(w.env.home.join("code/app/node_modules").exists());
        assert_eq!(w.journal.read().unwrap().entries, []);
        assert_eq!(w.pending.load().unwrap().entries, []);
    }

    #[test]
    fn nested_repositories_inside_artifacts_survive() {
        let w = World::new();
        w.file("app/package.json");
        w.file("app/node_modules/mylib/index.js");
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        assert_eq!(plan.items.len(), 1);
        // A repository appears inside the artifact after planning.
        let repo = w.env.home.join("app/node_modules/mylib");
        let git_init = std::process::Command::new("git")
            .args(["init", "-q"])
            .current_dir(&repo)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .status()
            .unwrap();
        assert!(git_init.success());
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Refused), 1, "{report:#?}");
        assert!(repo.join("index.js").exists());
        assert_eq!(
            w.plan(&Selection::All, now).items,
            [],
            "refused items are not planned"
        );
    }

    #[test]
    fn stale_plan_is_re_decided_with_fresh_ages() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let plan = w.plan(&Selection::Auto, now);
        assert_eq!(plan.items.len(), 1);
        // A deep edit does not change the top directory's mtime.
        let deep = w.env.home.join("code/app/node_modules/dep/index.js");
        fs::write(&deep, b"edited").unwrap();
        let report = w.apply(&plan, &agent(), util::now());
        assert_eq!(report.count(OutcomeKind::NeedsApproval), 1, "{report:#?}");
        assert!(deep.exists());
    }

    #[test]
    fn plan_cannot_downgrade_risk_or_force_permanent_delete() {
        let w = World::new();
        fixture_projects(&w);
        let now = later();
        let mut plan = w.plan(&Selection::All, now);
        for p in &mut plan.items {
            p.item.risk = crate::rules::Risk::Regenerable;
            p.mode = RemoveMode::Delete;
        }
        let report = w.apply(&plan, &Actor::Human, now);
        assert_eq!(report.count(OutcomeKind::Deleted), 1);
        assert_eq!(
            report.count(OutcomeKind::Trashed),
            1,
            "the venv still goes to the trash"
        );
        let agent_report = {
            let w = World::new();
            fixture_projects(&w);
            let mut plan = w.plan(&Selection::All, now);
            for p in &mut plan.items {
                p.item.risk = crate::rules::Risk::Regenerable;
            }
            w.apply(&plan, &agent(), now)
        };
        assert_eq!(agent_report.count(OutcomeKind::NeedsApproval), 1);
    }
}
