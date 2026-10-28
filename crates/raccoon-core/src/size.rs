//! Disk usage measurement of a directory tree.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rayon::prelude::*;

use crate::util;

/// Shared counters that frontends poll to show scan progress.
#[derive(Debug, Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Allocated bytes (`st_blocks * 512`), with hard links counted once.
    pub bytes: u64,
    pub files: u64,
    /// Newest modification time (Unix seconds) of anything in the tree.
    pub newest_mtime: i64,
    /// Entries that could not be inspected: unreadable, or cloud-only
    /// (dataless) directories that are deliberately not listed.
    pub unreadable: u64,
    /// A `.git` directory or file (worktree, submodule) exists in the tree.
    pub contains_git: bool,
    /// Entries on another device (mount points); never descended into.
    pub foreign_mounts: u64,
}

impl Usage {
    fn merge(mut self, other: Self) -> Self {
        self.bytes += other.bytes;
        self.files += other.files;
        self.newest_mtime = self.newest_mtime.max(other.newest_mtime);
        self.unreadable += other.unreadable;
        self.contains_git |= other.contains_git;
        self.foreign_mounts += other.foreign_mounts;
        self
    }
}

/// Measures `root` without following symlinks or crossing devices.
pub fn measure(root: &Path, progress: &Progress, cancel: &AtomicBool) -> Usage {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return Usage {
            unreadable: 1,
            ..Usage::default()
        };
    };
    let seen = Mutex::new(HashSet::new());
    let ctx = Ctx {
        dev: meta.dev(),
        seen: &seen,
        progress,
        cancel,
    };
    let own = ctx.account(&meta);
    ctx.descend(root, &meta, own)
}

struct Ctx<'a> {
    dev: u64,
    seen: &'a Mutex<HashSet<(u64, u64)>>,
    progress: &'a Progress,
    cancel: &'a AtomicBool,
}

impl Ctx<'_> {
    fn account(&self, meta: &fs::Metadata) -> Usage {
        let mtime = meta.mtime();
        if meta.nlink() > 1 && !meta.is_dir() {
            let key = (meta.dev(), meta.ino());
            let first = self
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key);
            if !first {
                return Usage {
                    newest_mtime: mtime,
                    ..Usage::default()
                };
            }
        }
        let bytes = meta.blocks() * 512;
        self.progress.bytes.fetch_add(bytes, Ordering::Relaxed);
        if meta.is_dir() {
            self.progress.dirs.fetch_add(1, Ordering::Relaxed);
        } else {
            self.progress.files.fetch_add(1, Ordering::Relaxed);
        }
        Usage {
            bytes,
            files: u64::from(!meta.is_dir()),
            newest_mtime: mtime,
            ..Usage::default()
        }
    }

    /// Adds the contents of `path` to `own` when it is a directory that may
    /// be listed. Cloud-only directories count as not inspected.
    fn descend(&self, path: &Path, meta: &fs::Metadata, own: Usage) -> Usage {
        if !meta.is_dir() {
            own
        } else if util::is_dataless(meta) {
            Usage {
                unreadable: own.unreadable + 1,
                ..own
            }
        } else {
            own.merge(self.walk(path))
        }
    }

    fn walk(&self, dir: &Path) -> Usage {
        if self.cancel.load(Ordering::Relaxed) {
            return Usage::default();
        }
        let Ok(entries) = fs::read_dir(dir) else {
            return Usage {
                unreadable: 1,
                ..Usage::default()
            };
        };
        let entries: Vec<_> = entries.collect();
        entries
            .into_par_iter()
            .map(|entry| {
                let Ok(entry) = entry else {
                    return Usage {
                        unreadable: 1,
                        ..Usage::default()
                    };
                };
                let path = entry.path();
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    return Usage {
                        unreadable: 1,
                        ..Usage::default()
                    };
                };
                if meta.dev() != self.dev {
                    // A mount point inside the tree: not ours to measure.
                    return Usage {
                        foreign_mounts: 1,
                        ..Usage::default()
                    };
                }
                let mut own = self.account(&meta);
                own.contains_git = entry.file_name() == ".git";
                self.descend(&path, &meta, own)
            })
            .reduce(Usage::default, Usage::merge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn measure_dir(path: &Path) -> Usage {
        measure(path, &Progress::default(), &AtomicBool::new(false))
    }

    #[test]
    fn counts_files_and_allocated_bytes() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("a"), vec![1u8; 10_000]).unwrap();
        fs::write(dir.path().join("sub/b"), vec![1u8; 10_000]).unwrap();
        let usage = measure_dir(dir.path());
        assert_eq!(usage.files, 2);
        assert!(usage.bytes >= 20_000, "{usage:?}");
        assert!(usage.newest_mtime > 0);
    }

    #[test]
    fn hard_links_are_counted_once() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a"), vec![1u8; 64 * 1024]).unwrap();
        let single = measure_dir(dir.path()).bytes;
        fs::hard_link(dir.path().join("a"), dir.path().join("b")).unwrap();
        let linked = measure_dir(dir.path());
        assert_eq!(linked.bytes, single);
        assert_eq!(linked.files, 1);
    }

    #[test]
    fn symlinks_are_not_followed() {
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("big"), vec![1u8; 256 * 1024]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        symlink(outside.path(), dir.path().join("link")).unwrap();
        let usage = measure_dir(dir.path());
        assert!(usage.bytes < 256 * 1024, "{usage:?}");
        assert_eq!(usage.files, 1, "the symlink itself is one entry");
    }

    #[test]
    fn unreadable_directories_are_reported_not_fatal() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("x"), b"x").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let usage = measure_dir(dir.path());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        // Root can read anything; only assert when the restriction applied.
        if !owned_by_root(dir.path()) {
            assert_eq!(usage.unreadable, 1);
        }
    }

    #[test]
    fn detects_nested_git_directories_and_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("a/b")).unwrap();
        assert!(!measure_dir(dir.path()).contains_git);
        fs::write(dir.path().join("a/b/.git"), b"gitdir: ../x").unwrap();
        assert!(measure_dir(dir.path()).contains_git);
    }

    #[test]
    fn cancellation_stops_descent() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(dir.path().join("sub/a"), b"a").unwrap();
        let usage = measure(dir.path(), &Progress::default(), &AtomicBool::new(true));
        assert_eq!(usage.files, 0);
    }

    /// Files we create are owned by our effective uid.
    fn owned_by_root(path: &Path) -> bool {
        fs::metadata(path).is_ok_and(|m| m.uid() == 0)
    }
}
