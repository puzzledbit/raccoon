//! Undoing trash-backed removals recorded in the journal.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::journal::{Actor, Entry, Journal, Outcome};
use crate::remove::Remover;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum RestoreOutcome {
    Restored,
    NotRestorable { reason: String },
    Failed { error: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreResult {
    pub item_id: String,
    pub path: PathBuf,
    pub outcome: RestoreOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    pub op_id: String,
    pub results: Vec<RestoreResult>,
}

#[derive(Debug, thiserror::Error)]
pub enum RestoreError {
    #[error("cannot read journal: {0}")]
    Journal(std::io::Error),
    #[error("no operation with id {0}")]
    UnknownOp(String),
    #[error("nothing to restore")]
    Nothing,
}

/// Restores the removals of `op_id`, or of the most recent operation that
/// still has restorable items.
///
/// `destination_ok` vets each journal entry's original path before anything
/// is moved back; journal contents are not trusted. Only `Session` calls
/// this, so the human-only check cannot be skipped.
pub(crate) fn restore(
    journal: &Journal,
    remover: &dyn Remover,
    op_id: Option<&str>,
    actor: &Actor,
    now: i64,
    destination_ok: &dyn Fn(&Entry) -> Result<(), String>,
) -> Result<RestoreReport, RestoreError> {
    let entries = journal.read().map_err(RestoreError::Journal)?.entries;
    let restored: HashSet<(&str, &str)> = entries
        .iter()
        .filter_map(|e| match &e.outcome {
            Outcome::Restored { from_op } => Some((from_op.as_str(), e.item_id.as_str())),
            _ => None,
        })
        .collect();
    let open = |e: &&Entry| {
        e.outcome.removed() && !restored.contains(&(e.op_id.as_str(), e.item_id.as_str()))
    };

    let target = match op_id {
        Some(id) => {
            if !entries.iter().any(|e| e.op_id == id) {
                return Err(RestoreError::UnknownOp(id.to_owned()));
            }
            id.to_owned()
        }
        None => entries
            .iter()
            .rev()
            .find(|e| {
                open(e)
                    && matches!(
                        e.outcome,
                        Outcome::Trashed {
                            trash_path: Some(_)
                        }
                    )
            })
            .map(|e| e.op_id.clone())
            .ok_or(RestoreError::Nothing)?,
    };

    let mut results = Vec::new();
    for entry in entries.iter().filter(|e| e.op_id == target).filter(open) {
        let outcome = match &entry.outcome {
            Outcome::Trashed {
                trash_path: Some(trashed),
            } => match destination_ok(entry) {
                Err(reason) => RestoreOutcome::NotRestorable { reason },
                Ok(()) => match remover.untrash(trashed, &entry.path) {
                    Ok(()) => RestoreOutcome::Restored,
                    Err(e) => RestoreOutcome::Failed {
                        error: e.to_string(),
                    },
                },
            },
            Outcome::Trashed { trash_path: None } => RestoreOutcome::NotRestorable {
                reason: "trash location unknown; restore it from the system trash".to_owned(),
            },
            _ => RestoreOutcome::NotRestorable {
                reason: "item was deleted permanently".to_owned(),
            },
        };
        if outcome == RestoreOutcome::Restored {
            journal
                .append(&Entry {
                    op_id: format!("restore-{target}"),
                    at: now,
                    actor: actor.clone(),
                    outcome: Outcome::Restored {
                        from_op: target.clone(),
                    },
                    ..entry.clone()
                })
                .map_err(RestoreError::Journal)?;
        }
        results.push(RestoreResult {
            item_id: entry.item_id.clone(),
            path: entry.path.clone(),
            outcome,
        });
    }
    if results.is_empty() {
        return Err(RestoreError::Nothing);
    }
    Ok(RestoreReport {
        op_id: target,
        results,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::remove::testing::FakeRemover;
    use crate::rules::Risk;

    fn id(path: &Path) -> crate::scan::Identity {
        crate::scan::Identity::of(path).unwrap()
    }

    fn entry(op: &str, item: &str, path: &Path, outcome: Outcome) -> Entry {
        Entry {
            op_id: op.to_owned(),
            at: 1,
            actor: Actor::Human,
            item_id: item.to_owned(),
            path: path.to_path_buf(),
            rule_id: "r".to_owned(),
            risk: Risk::Redownloadable,
            bytes: 1,
            outcome,
        }
    }

    #[test]
    fn restores_trashed_items_once_and_reports_deleted_ones() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(&dir.path().join("journal.jsonl"));
        let remover = FakeRemover::new(&dir.path().join("trash"));
        let original = dir.path().join("cache");
        fs::create_dir(&original).unwrap();
        fs::write(original.join("f"), b"x").unwrap();
        let trashed = crate::remove::Remover::trash(&remover, &original, &id(&original)).unwrap();
        journal
            .append(&entry(
                "op1",
                "a",
                &original,
                Outcome::Trashed {
                    trash_path: trashed,
                },
            ))
            .unwrap();
        journal
            .append(&entry(
                "op1",
                "b",
                &dir.path().join("gone"),
                Outcome::Deleted,
            ))
            .unwrap();

        let report = restore(&journal, &remover, None, &Actor::Human, 2, &|_| Ok(())).unwrap();
        assert_eq!(report.op_id, "op1");
        assert_eq!(report.results[0].outcome, RestoreOutcome::Restored);
        assert!(matches!(
            report.results[1].outcome,
            RestoreOutcome::NotRestorable { .. }
        ));
        assert!(original.join("f").exists());

        // The trashed item is restored only once.
        let again = restore(&journal, &remover, Some("op1"), &Actor::Human, 3, &|_| {
            Ok(())
        })
        .unwrap();
        assert_eq!(again.results.len(), 1);
        assert!(matches!(
            again.results[0].outcome,
            RestoreOutcome::NotRestorable { .. }
        ));
    }

    #[test]
    fn occupied_original_path_is_a_failure() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(&dir.path().join("journal.jsonl"));
        let remover = FakeRemover::new(&dir.path().join("trash"));
        let original = dir.path().join("cache");
        fs::create_dir(&original).unwrap();
        let trashed = crate::remove::Remover::trash(&remover, &original, &id(&original)).unwrap();
        fs::create_dir(&original).unwrap();
        journal
            .append(&entry(
                "op1",
                "a",
                &original,
                Outcome::Trashed {
                    trash_path: trashed,
                },
            ))
            .unwrap();
        let report = restore(&journal, &remover, None, &Actor::Human, 2, &|_| Ok(())).unwrap();
        assert!(matches!(
            report.results[0].outcome,
            RestoreOutcome::Failed { .. }
        ));
    }

    #[test]
    fn errors_for_unknown_op_and_empty_journal() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(&dir.path().join("journal.jsonl"));
        let remover = FakeRemover::new(&dir.path().join("trash"));
        assert!(matches!(
            restore(&journal, &remover, None, &Actor::Human, 1, &|_| Ok(())),
            Err(RestoreError::Nothing)
        ));
        assert!(matches!(
            restore(&journal, &remover, Some("x"), &Actor::Human, 1, &|_| Ok(())),
            Err(RestoreError::UnknownOp(_))
        ));
    }
}
