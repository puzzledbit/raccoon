//! Persistent, read-only Explore observations. These files cannot become plans.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::AtomicBool;

use serde::{Deserialize, Serialize};

use crate::explore::{self, DirectoryId};

const VERSION: u8 = 1;
const MAX_ROWS: usize = 10_000;
const MAX_DIRS: usize = 64;
const MAX_DOCUMENT: u64 = 16 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    version: u8,
    pub root: PathBuf,
    pub captured_at: i64,
    pub depth: u8,
    pub incomplete: bool,
    pub rows: Vec<Row>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Row {
    pub path: PathBuf,
    pub bytes: u64,
    pub directory: bool,
    pub boundary: bool,
}

#[derive(Debug)]
pub struct Change {
    pub path: PathBuf,
    pub before: Option<u64>,
    pub after: Option<u64>,
}

impl Change {
    pub fn delta(&self) -> i128 {
        i128::from(self.after.unwrap_or_default()) - i128::from(self.before.unwrap_or_default())
    }
}

impl Snapshot {
    pub fn capture(root: &Path, depth: u8, now: i64) -> io::Result<Self> {
        if !(1..=5).contains(&depth) {
            return Err(invalid("snapshot depth must be between 1 and 5"));
        }
        let mut snapshot = Self {
            version: VERSION,
            root: root.to_path_buf(),
            captured_at: now,
            depth,
            incomplete: false,
            rows: Vec::new(),
        };
        let mut remaining_dirs = MAX_DIRS;
        snapshot.visit(
            root,
            None,
            depth,
            &mut remaining_dirs,
            &AtomicBool::new(false),
        )?;
        Ok(snapshot)
    }

    fn visit(
        &mut self,
        folder: &Path,
        expected: Option<DirectoryId>,
        depth: u8,
        remaining_dirs: &mut usize,
        cancel: &AtomicBool,
    ) -> io::Result<()> {
        let listing = explore::tree_listing(folder, expected, cancel)?;
        self.incomplete |= listing.incomplete;
        for entry in listing.entries.iter() {
            if self.rows.len() == MAX_ROWS {
                self.incomplete = true;
                break;
            }
            let relative = entry
                .path
                .strip_prefix(&self.root)
                .map_err(io::Error::other)?
                .to_path_buf();
            self.rows.push(Row {
                path: relative,
                bytes: entry.bytes,
                directory: entry.is_dir,
                boundary: listing.boundary_skips.contains(&entry.path),
            });
            if depth > 1
                && let Some(identity) = listing.preload_identity(&entry.path)
            {
                if *remaining_dirs == 0 {
                    self.incomplete = true;
                    continue;
                }
                *remaining_dirs -= 1;
                if self
                    .visit(
                        &entry.path,
                        Some(identity),
                        depth - 1,
                        remaining_dirs,
                        cancel,
                    )
                    .is_err()
                {
                    self.incomplete = true;
                }
            }
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(&self)?;
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_DOCUMENT {
            return Err(invalid("snapshot exceeds the document size limit"));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temporary = parent.join(format!(
            ".raccoon-snapshot-{}.tmp",
            crate::util::unique_suffix()
        ));
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let result = file.write_all(&bytes).and_then(|()| file.sync_all());
        drop(file);
        let result = result.and_then(|()| crate::fsat::rename_noreplace(&temporary, path));
        if result.is_err() {
            let _ = std::fs::remove_file(&temporary);
        }
        result
    }

    pub fn read(path: &Path) -> io::Result<Self> {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        let file = File::from(fd);
        if !file.metadata()?.is_file() {
            return Err(invalid("snapshot must be a regular file"));
        }
        let mut data = Vec::new();
        file.take(MAX_DOCUMENT + 1).read_to_end(&mut data)?;
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_DOCUMENT {
            return Err(invalid("snapshot exceeds the document size limit"));
        }
        let snapshot: Self = serde_json::from_slice(&data)?;
        let mut paths = BTreeSet::new();
        if snapshot.version != VERSION
            || !snapshot.root.is_absolute()
            || !(1..=5).contains(&snapshot.depth)
            || snapshot.rows.len() > MAX_ROWS
            || snapshot.rows.iter().any(|row| {
                row.path.as_os_str().is_empty()
                    || !row
                        .path
                        .components()
                        .all(|part| matches!(part, Component::Normal(_)))
                    || row.path.components().count() > usize::from(snapshot.depth)
                    || !paths.insert(&row.path)
            })
        {
            return Err(invalid("invalid snapshot version, scope, or entry paths"));
        }
        Ok(snapshot)
    }

    pub fn diff(&self, after: &Self) -> io::Result<Vec<Change>> {
        if self.root != after.root || self.depth != after.depth {
            return Err(invalid("snapshots must have the same root and depth"));
        }
        if self.incomplete || after.incomplete {
            return Err(invalid("cannot compare incomplete snapshots"));
        }
        let boundaries = |scan: &Self| -> BTreeSet<PathBuf> {
            scan.rows
                .iter()
                .filter(|row| row.boundary)
                .map(|row| row.path.clone())
                .collect()
        };
        if boundaries(self) != boundaries(after) {
            return Err(invalid("snapshots have different filesystem boundaries"));
        }
        let mut pairs = BTreeMap::<_, (Option<(u64, bool)>, Option<(u64, bool)>)>::new();
        for row in self.rows.iter().filter(|row| !row.boundary) {
            pairs.entry(&row.path).or_default().0 = Some((row.bytes, row.directory));
        }
        for row in after.rows.iter().filter(|row| !row.boundary) {
            pairs.entry(&row.path).or_default().1 = Some((row.bytes, row.directory));
        }
        let mut changes: Vec<_> = pairs
            .into_iter()
            .filter(|(_, (before, after))| before != after)
            .map(|(path, (before, after))| Change {
                path: path.clone(),
                before: before.map(|(bytes, _)| bytes),
                after: after.map(|(bytes, _)| bytes),
            })
            .collect();
        changes.sort_unstable_by(|a, b| {
            b.delta()
                .unsigned_abs()
                .cmp(&a.delta().unsigned_abs())
                .then_with(|| a.path.cmp(&b.path))
        });
        Ok(changes)
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_scan_reopens_and_compares_without_touching_the_tree() {
        let temp = tempfile::tempdir().unwrap();
        let folder = temp.path().canonicalize().unwrap();
        let tree = folder.join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(tree.join("file"), [1; 4096]).unwrap();
        let before = Snapshot::capture(&tree, 1, 0).unwrap();
        let index = folder.join("baseline.json");
        before.save(&index).unwrap();
        assert!(before.save(&index).is_err());
        std::fs::write(tree.join("file"), vec![1; 32768]).unwrap();
        let after = Snapshot::capture(&tree, 1, 1).unwrap();
        std::fs::remove_dir_all(&tree).unwrap();
        let before = Snapshot::read(&index).unwrap();
        let changes = before.diff(&after).unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, Path::new("file"));
        assert!(changes[0].delta() > 0);
    }
}
