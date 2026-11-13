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
    measure_with(root, &[], progress, cancel)
}

/// [`measure`], not counting git clones a tool manages in `managed_git`
/// subdirectories (see `Rule::managed_git`) as nested repositories.
pub fn measure_with(
    root: &Path,
    managed_git: &[&str],
    progress: &Progress,
    cancel: &AtomicBool,
) -> Usage {
    let Ok(meta) = fs::symlink_metadata(root) else {
        return Usage {
            unreadable: 1,
            ..Usage::default()
        };
    };
    let seen = Mutex::new(HashSet::new());
    let ctx = Ctx {
        root,
        managed_git,
        dev: meta.dev(),
        seen: &seen,
        progress,
        cancel,
    };
    let own = ctx.account(&meta);
    ctx.report(&own, u64::from(meta.is_dir()));
    ctx.descend(root, &meta, own)
}

struct Ctx<'a> {
    root: &'a Path,
    managed_git: &'a [&'a str],
    dev: u64,
    seen: &'a Mutex<HashSet<(u64, u64)>>,
    progress: &'a Progress,
    cancel: &'a AtomicBool,
}

impl Ctx<'_> {
    /// Whether `git` (a `.git` entry) is `…/<managed>/<child>/.git` inside
    /// the root.
    fn is_managed_clone(&self, git: &Path) -> bool {
        let Ok(rel) = git.strip_prefix(self.root) else {
            return false;
        };
        let parts: Vec<_> = rel.components().collect();
        parts.len() >= 3
            && self
                .managed_git
                .iter()
                .any(|m| parts[parts.len() - 3].as_os_str() == *m)
    }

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
        Usage {
            bytes: meta.blocks() * 512,
            files: u64::from(!meta.is_dir()),
            newest_mtime: mtime,
            ..Usage::default()
        }
    }

    /// Publishes progress once per directory: shared counters updated per
    /// file make every thread contend for the same cache line.
    fn report(&self, usage: &Usage, dirs: u64) {
        self.progress
            .bytes
            .fetch_add(usage.bytes, Ordering::Relaxed);
        self.progress
            .files
            .fetch_add(usage.files, Ordering::Relaxed);
        self.progress.dirs.fetch_add(dirs, Ordering::Relaxed);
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

    /// Entries of one directory are measured on this thread; only
    /// subdirectories fan out, since a task per file costs more than its
    /// `lstat`.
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
        let mut here = Usage::default();
        let mut subdirs = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                here.unreadable += 1;
                continue;
            };
            // Does not follow symlinks; stats relative to the open
            // directory where the platform allows.
            let Ok(meta) = entry.metadata() else {
                here.unreadable += 1;
                continue;
            };
            if meta.dev() != self.dev {
                // A mount point inside the tree: not ours to measure.
                here.foreign_mounts += 1;
                continue;
            }
            let mut own = self.account(&meta);
            // Only a `.git` directory can be the tool's clone; a `.git` file
            // there is a worktree or submodule of the user's.
            own.contains_git = entry.file_name() == ".git"
                && !(meta.is_dir() && self.is_managed_clone(&entry.path()));
            if meta.is_dir() {
                subdirs.push((entry.path(), meta, own));
            } else {
                here = here.merge(own);
            }
        }
        let dirs = subdirs.len() as u64;
        let dir_own = subdirs
            .iter()
            .fold(Usage::default(), |acc, (_, _, own)| acc.merge(*own));
        self.report(&here.merge(dir_own), dirs);
        here.merge(
            subdirs
                .into_par_iter()
                .map(|(path, meta, own)| self.descend(&path, &meta, own))
                .reduce(Usage::default, Usage::merge),
        )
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
    fn only_clones_directly_in_a_managed_directory_are_not_repositories() {
        let managed = ["checkouts"];
        let git_at = |rel: &str| {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir_all(dir.path().join(rel)).unwrap();
            measure_with(
                dir.path(),
                &managed,
                &Progress::default(),
                &AtomicBool::new(false),
            )
            .contains_git
        };
        for rel in [
            "checkouts/swift-collections/.git",
            "index-build/checkouts/swift-collections/.git",
            "DerivedData/SourcePackages/checkouts/swift-collections/.git",
        ] {
            assert!(!git_at(rel), "{rel} is a managed clone");
        }
        for rel in [
            ".git",
            "checkouts/.git",
            "checkouts/pkg/nested/.git",
            "index-build/checkouts/.git",
            "repositories/pkg/.git",
            "other/pkg/.git",
        ] {
            assert!(git_at(rel), "{rel} is still a nested repository");
        }
        // At a managed position, only a `.git` directory is the tool's.
        let dir = tempfile::tempdir().unwrap();
        let clone = dir.path().join("checkouts/pkg");
        fs::create_dir_all(&clone).unwrap();
        fs::write(clone.join(".git"), b"gitdir: /elsewhere/.git/worktrees/pkg").unwrap();
        let usage = measure_with(
            dir.path(),
            &managed,
            &Progress::default(),
            &AtomicBool::new(false),
        );
        assert!(usage.contains_git, "a .git file is a worktree or submodule");
        let dir = tempfile::tempdir().unwrap();
        let clone = dir.path().join("checkouts/pkg");
        fs::create_dir_all(&clone).unwrap();
        std::os::unix::fs::symlink("/elsewhere", clone.join(".git")).unwrap();
        let usage = measure_with(
            dir.path(),
            &managed,
            &Progress::default(),
            &AtomicBool::new(false),
        );
        assert!(usage.contains_git, "a .git symlink is not the tool's clone");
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
