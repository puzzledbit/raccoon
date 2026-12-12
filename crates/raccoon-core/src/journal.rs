//! Append-only record of every removal attempt, used for history and restore.

use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::config::RemoveMode;
use crate::rules::Risk;
use crate::util;

/// Who asked for an operation. Serialized as `"human"` or `"agent:<client>"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    Human,
    Agent { client: String },
}

/// Characters allowed in an agent's client name (`agent:<client>`).
pub const fn is_client_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')
}

/// Longest client name kept.
pub const MAX_CLIENT_LEN: usize = 32;

impl Actor {
    pub fn agent(client: &str) -> Self {
        Self::Agent {
            client: client.to_owned(),
        }
    }

    pub const fn is_human(&self) -> bool {
        matches!(self, Self::Human)
    }
}

impl std::fmt::Display for Actor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Human => f.write_str("human"),
            Self::Agent { client } => write!(f, "agent:{client}"),
        }
    }
}

impl Serialize for Actor {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Actor {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        match text.split_once(':') {
            None if text == "human" => Ok(Self::Human),
            Some(("agent", client)) => Ok(Self::agent(client)),
            _ => Err(serde::de::Error::custom(format!("invalid actor {text:?}"))),
        }
    }
}

/// The result category of an [`Outcome`], for counting and display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutcomeKind {
    Deleted,
    Trashed,
    Restored,
    DryRun,
    NeedsApproval,
    Refused,
    ChangedSincePlan,
    Failed,
}

impl OutcomeKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Deleted => "deleted",
            Self::Trashed => "trashed",
            Self::Restored => "restored",
            Self::DryRun => "dry_run",
            Self::NeedsApproval => "needs_approval",
            Self::Refused => "refused",
            Self::ChangedSincePlan => "changed_since_plan",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Outcome {
    Deleted,
    /// `trash_path` is where the item went (macOS, private trash) or the
    /// trash entry id (freedesktop `.trashinfo`), when known.
    Trashed {
        trash_path: Option<PathBuf>,
    },
    Restored {
        from_op: String,
    },
    /// What would have happened; `mode` is how it would have been removed.
    DryRun {
        mode: RemoveMode,
    },
    NeedsApproval {
        reason: String,
    },
    Refused {
        reason: String,
    },
    ChangedSincePlan {
        detail: String,
    },
    Failed {
        error: String,
    },
}

impl Outcome {
    pub const fn kind(&self) -> OutcomeKind {
        match self {
            Self::Deleted => OutcomeKind::Deleted,
            Self::Trashed { .. } => OutcomeKind::Trashed,
            Self::Restored { .. } => OutcomeKind::Restored,
            Self::DryRun { .. } => OutcomeKind::DryRun,
            Self::NeedsApproval { .. } => OutcomeKind::NeedsApproval,
            Self::Refused { .. } => OutcomeKind::Refused,
            Self::ChangedSincePlan { .. } => OutcomeKind::ChangedSincePlan,
            Self::Failed { .. } => OutcomeKind::Failed,
        }
    }

    /// Whether the item left its original location.
    pub const fn removed(&self) -> bool {
        matches!(self, Self::Deleted | Self::Trashed { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub op_id: String,
    pub at: i64,
    pub actor: Actor,
    pub item_id: String,
    pub path: PathBuf,
    pub rule_id: String,
    pub risk: Risk,
    pub bytes: u64,
    pub outcome: Outcome,
}

/// One operation (an apply or a restore) as recorded in the journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Operation {
    pub op_id: String,
    pub at: i64,
    pub actor: Actor,
    pub freed_bytes: u64,
    pub counts: std::collections::BTreeMap<OutcomeKind, usize>,
    pub entries: Vec<Entry>,
}

/// Groups consecutive journal entries by operation, oldest first.
pub fn operations(entries: &[Entry]) -> Vec<Operation> {
    let mut ops: Vec<Operation> = Vec::new();
    for entry in entries {
        if ops.last().is_none_or(|o| o.op_id != entry.op_id) {
            ops.push(Operation {
                op_id: entry.op_id.clone(),
                at: entry.at,
                actor: entry.actor.clone(),
                freed_bytes: 0,
                counts: std::collections::BTreeMap::new(),
                entries: Vec::new(),
            });
        }
        let Some(op) = ops.last_mut() else { continue };
        if entry.outcome.removed() {
            op.freed_bytes += entry.bytes;
        }
        *op.counts.entry(entry.outcome.kind()).or_default() += 1;
        op.entries.push(entry.clone());
    }
    ops
}

#[derive(Debug, Clone)]
pub struct Journal {
    path: PathBuf,
}

#[derive(Debug, Default)]
pub struct Records {
    pub entries: Vec<Entry>,
    forgotten_restores: Vec<RestoreMarker>,
    /// Lines that could not be parsed (e.g. truncated by a crash).
    pub skipped: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct RestoreMarker {
    restored_from: String,
    restored_item: String,
}

impl Records {
    pub fn restored(&self) -> std::collections::HashSet<(&str, &str)> {
        self.entries
            .iter()
            .filter_map(|entry| match &entry.outcome {
                Outcome::Restored { from_op } => Some((from_op.as_str(), entry.item_id.as_str())),
                _ => None,
            })
            .chain(
                self.forgotten_restores
                    .iter()
                    .map(|marker| (marker.restored_from.as_str(), marker.restored_item.as_str())),
            )
            .collect()
    }
}

impl Journal {
    pub fn new(path: &Path) -> Self {
        Self {
            path: path.to_path_buf(),
        }
    }

    fn lock(&self) -> io::Result<fs::File> {
        if let Some(parent) = self.path.parent() {
            util::create_private_dir(parent)?;
        }
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(self.path.with_extension("lock"))?;
        rustix::fs::flock(&file, rustix::fs::FlockOperation::LockExclusive)?;
        Ok(file)
    }

    /// Appends an entry and syncs it to disk before returning, so a removal
    /// is never followed by a lost record.
    pub fn append(&self, entry: &Entry) -> io::Result<()> {
        let _lock = self.lock()?;
        let mut line = serde_json::to_vec(entry).map_err(io::Error::other)?;
        line.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        // One write call per line keeps concurrent appenders from interleaving.
        file.write_all(&line)?;
        file.sync_data()
    }

    pub fn read(&self) -> io::Result<Records> {
        let file = match fs::File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Records::default()),
            Err(e) => return Err(e),
        };
        let mut records = Records::default();
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str(&line) {
                Ok(entry) => records.entries.push(entry),
                Err(_) => match serde_json::from_str::<RestoreMarker>(&line) {
                    Ok(marker) => records.forgotten_restores.push(marker),
                    Err(_) => records.skipped += 1,
                },
            }
        }
        Ok(records)
    }

    /// Forget one operation or the entire journal. Never modifies files in Trash.
    pub fn forget(&self, op_id: Option<&str>) -> io::Result<usize> {
        let _lock = self.lock()?;
        let original = match fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(error) => return Err(error),
        };
        let mut updated = Vec::new();
        let mut removed = 0;
        for line in original.split_inclusive(|byte| *byte == b'\n') {
            if let Ok(entry) = serde_json::from_slice::<Entry>(line)
                && op_id.is_none_or(|id| id == entry.op_id)
            {
                removed += 1;
                if let (Some(_), Outcome::Restored { from_op }) = (op_id, entry.outcome) {
                    let marker = RestoreMarker {
                        restored_from: from_op,
                        restored_item: entry.item_id,
                    };
                    serde_json::to_writer(&mut updated, &marker).map_err(io::Error::other)?;
                    updated.push(b'\n');
                }
            } else if op_id.is_some() {
                updated.extend_from_slice(line);
            }
        }
        if removed > 0 || (op_id.is_none() && !original.is_empty()) {
            util::write_private_atomic(&self.path, &updated)?;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn entry(op: &str, outcome: Outcome) -> Entry {
        Entry {
            op_id: op.to_owned(),
            at: 1,
            actor: Actor::agent("test"),
            item_id: "i".to_owned(),
            path: PathBuf::from("/x"),
            rule_id: "r".to_owned(),
            risk: Risk::Regenerable,
            bytes: 5,
            outcome,
        }
    }

    #[test]
    fn append_read_and_skip_corrupt_lines() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(&dir.path().join("state/journal.jsonl"));
        assert_eq!(journal.read().unwrap().entries, []);
        journal.append(&entry("a", Outcome::Deleted)).unwrap();
        let mut f = OpenOptions::new().append(true).open(&journal.path).unwrap();
        f.write_all(b"{truncated\n").unwrap();
        journal
            .append(&entry("b", Outcome::Trashed { trash_path: None }))
            .unwrap();
        let records = journal.read().unwrap();
        assert_eq!(records.entries.len(), 2);
        assert_eq!(records.skipped, 1);
        assert_eq!(records.entries[1].op_id, "b");
        let mode = fs::metadata(&journal.path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn actor_serializes_as_string() {
        let json = serde_json::to_string(&Actor::agent("mcp")).unwrap();
        assert_eq!(json, "\"agent:mcp\"");
        assert_eq!(
            serde_json::from_str::<Actor>("\"human\"").unwrap(),
            Actor::Human
        );
        assert!(serde_json::from_str::<Actor>("\"root\"").is_err());
    }

    #[test]
    fn forget_keeps_other_rows_and_restore_bookkeeping() {
        let dir = tempfile::tempdir().unwrap();
        let journal = Journal::new(&dir.path().join("journal.jsonl"));
        journal
            .append(&entry("trash", Outcome::Trashed { trash_path: None }))
            .unwrap();
        journal
            .append(&entry(
                "restore",
                Outcome::Restored {
                    from_op: "trash".to_owned(),
                },
            ))
            .unwrap();
        journal.append(&entry("other", Outcome::Deleted)).unwrap();
        assert_eq!(journal.forget(Some("restore")).unwrap(), 1);
        let records = journal.read().unwrap();
        assert_eq!(
            records
                .entries
                .iter()
                .map(|entry| entry.op_id.as_str())
                .collect::<Vec<_>>(),
            ["trash", "other"]
        );
        assert!(records.restored().contains(&("trash", "i")));
        assert_eq!(records.skipped, 0);
        assert_eq!(journal.forget(None).unwrap(), 2);
        let records = journal.read().unwrap();
        assert_eq!(records.entries, []);
        assert!(records.restored().is_empty());
        journal.append(&entry("new", Outcome::Deleted)).unwrap();
        assert_eq!(journal.read().unwrap().entries[0].op_id, "new");
    }

    #[test]
    fn groups_operations_and_counts_outcomes() {
        let entries = vec![
            entry("a", Outcome::Deleted),
            entry(
                "a",
                Outcome::Refused {
                    reason: "x".to_owned(),
                },
            ),
            entry("b", Outcome::Deleted),
        ];
        let ops = operations(&entries);
        assert_eq!(ops.len(), 2);
        assert_eq!(ops[0].freed_bytes, 5);
        assert_eq!(ops[0].counts[&OutcomeKind::Refused], 1);
    }
}
