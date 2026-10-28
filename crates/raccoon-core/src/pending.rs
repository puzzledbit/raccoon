//! Items an agent wanted removed but that need a human's approval.

use std::fs;
use std::io;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::env::Env;
use crate::journal::Actor;
use crate::scan::Item;
use crate::util;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingEntry {
    pub item: Item,
    pub requested_by: Actor,
    /// Why the policy wanted a human to decide.
    pub reason: String,
    pub requested_at: i64,
    pub plan_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Queue {
    pub entries: Vec<PendingEntry>,
}

/// File-backed pending queue. Every mutation holds an exclusive lock so the
/// MCP server and CLI can share it.
#[derive(Debug, Clone)]
pub struct PendingStore {
    path: PathBuf,
    lock_path: PathBuf,
}

impl PendingStore {
    pub fn new(env: &Env) -> Self {
        let path = env.pending_file();
        Self {
            lock_path: path.with_extension("lock"),
            path,
        }
    }

    pub fn load(&self) -> io::Result<Queue> {
        match fs::read(&self.path) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Queue::default()),
            Err(e) => Err(e),
        }
    }

    /// Runs `f` on the queue under an exclusive lock and saves the result.
    pub fn update<T>(&self, f: impl FnOnce(&mut Queue) -> T) -> io::Result<T> {
        if let Some(parent) = self.lock_path.parent() {
            util::create_private_dir(parent)?;
        }
        let lock = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&self.lock_path)?;
        lock.lock()?;
        let mut queue = self.load()?;
        let out = f(&mut queue);
        let bytes = serde_json::to_vec_pretty(&queue).map_err(io::Error::other)?;
        util::write_private_atomic(&self.path, &bytes)?;
        Ok(out)
    }

    /// Adds entries, replacing older requests for the same item.
    pub fn add(&self, entries: Vec<PendingEntry>) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        self.update(|q| {
            for entry in entries {
                q.entries.retain(|e| e.item.id != entry.item.id);
                q.entries.push(entry);
            }
        })
    }

    /// Removes and returns the entries with these ids (all when `ids` is None).
    pub fn take(&self, ids: Option<&[String]>) -> io::Result<Vec<PendingEntry>> {
        self.update(|q| {
            let (taken, kept) = std::mem::take(&mut q.entries)
                .into_iter()
                .partition(|e| ids.is_none_or(|ids| ids.contains(&e.item.id)));
            q.entries = kept;
            taken
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Risk;

    fn entry(env: &Env, name: &str) -> PendingEntry {
        let path = env.home.join(name);
        PendingEntry {
            item: Item::fixture(env, path, Risk::Redownloadable, false),
            requested_by: Actor::agent("test"),
            reason: "test".to_owned(),
            requested_at: 1,
            plan_id: "p".to_owned(),
        }
    }

    #[test]
    fn add_dedupes_and_take_removes() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        let store = PendingStore::new(&env);
        store.add(vec![entry(&env, "a"), entry(&env, "b")]).unwrap();
        store.add(vec![entry(&env, "a")]).unwrap();
        assert_eq!(store.load().unwrap().entries.len(), 2);
        let a_id = entry(&env, "a").item.id;
        let taken = store.take(Some(&[a_id])).unwrap();
        assert_eq!(taken.len(), 1);
        assert_eq!(store.load().unwrap().entries.len(), 1);
        assert_eq!(store.take(None).unwrap().len(), 1);
        assert_eq!(store.load().unwrap().entries, []);
    }
}
