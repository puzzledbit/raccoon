//! Disk usage measurement of a directory tree.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::fd::BorrowedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use rayon::prelude::*;
use rustix::fs::{AtFlags, Dir, FileType, Stat, fstat, statat};

use crate::{fsat, util};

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
    let own = ctx.account((&meta).into());
    ctx.report(&own, u64::from(meta.is_dir()));
    ctx.descend(root, &meta, own)
}

/// Apply-time measurement starts with a checked directory and never resolves
/// a descendant via the original path. An incomplete walk is an error.
pub(crate) fn measure_open(
    root: BorrowedFd<'_>,
    meta: &fs::Metadata,
    managed_git: &[&str],
) -> io::Result<Usage> {
    let seen = Mutex::new(HashSet::new());
    let ctx = Ctx {
        root: Path::new(""),
        managed_git,
        dev: meta.dev(),
        seen: &seen,
        progress: &Progress::default(),
        cancel: &AtomicBool::new(false),
    };
    if util::is_dataless(meta) {
        return Err(io::Error::other("directory contents are cloud-only"));
    }
    let mut usage = ctx.account(meta.into());
    let entries = Dir::new(fsat::open_child(root, ".")?)?;
    ctx.walk_open(entries, Path::new(""), 0, &mut usage, true)?;
    Ok(usage)
}

/// TUI accounting starts at an already inspected child and never re-resolves
/// its absolute path. Unreadable branches contribute the usage seen so far.
pub(crate) fn measure_explore_child(
    parent: impl std::os::fd::AsFd,
    name: &std::ffi::CStr,
    stat: &Stat,
    cancel: &AtomicBool,
) -> Usage {
    let ctx = Ctx {
        root: Path::new(""),
        managed_git: &[],
        dev: fsat::key(stat).0,
        seen: &Mutex::new(HashSet::new()),
        progress: &Progress::default(),
        cancel,
    };
    let meta = Entry::from(stat);
    let mut usage = ctx.account(meta);
    if meta.directory
        && !stat_is_dataless(stat)
        && !cancel.load(Ordering::Relaxed)
        && ctx
            .open_and_walk(parent, name, stat, Path::new(""), 0, &mut usage, false)
            .is_err()
    {
        usage.unreadable += 1;
    }
    usage
}

#[derive(Clone, Copy)]
struct Entry {
    dev: u64,
    ino: u64,
    mtime: i64,
    bytes: u64,
    hard_linked: bool,
    directory: bool,
}

impl From<&fs::Metadata> for Entry {
    fn from(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime: meta.mtime(),
            bytes: meta.blocks() * 512,
            hard_linked: meta.nlink() > 1,
            directory: meta.is_dir(),
        }
    }
}

pub(crate) fn file_stat(stat: &Stat) -> (u64, i64) {
    let entry = Entry::from(stat);
    (entry.bytes, entry.mtime)
}

impl From<&Stat> for Entry {
    #[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
    fn from(meta: &Stat) -> Self {
        let (dev, ino) = fsat::key(meta);
        Self {
            dev,
            ino,
            mtime: meta.st_mtime as i64,
            bytes: (meta.st_blocks as u64) * 512,
            hard_linked: meta.st_nlink > 1,
            directory: FileType::from_raw_mode(meta.st_mode) == FileType::Directory,
        }
    }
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

    fn account(&self, meta: Entry) -> Usage {
        let mtime = meta.mtime;
        if meta.hard_linked && !meta.directory {
            let key = (meta.dev, meta.ino);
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
            bytes: meta.bytes,
            files: u64::from(!meta.directory),
            newest_mtime: mtime,
            ..Usage::default()
        }
    }

    fn walk_open(
        &self,
        mut entries: Dir,
        relative: &Path,
        depth: usize,
        usage: &mut Usage,
        strict: bool,
    ) -> io::Result<()> {
        if depth >= fsat::MAX_DEPTH {
            return Err(io::Error::other(
                "directory exceeds the measurement depth limit",
            ));
        }
        while let Some(entry) = entries.read() {
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let dir = entries.fd()?;
            let stat = match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
                Ok(stat) => stat,
                Err(_) if !strict => {
                    usage.unreadable += 1;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if fsat::key(&stat).0 != self.dev {
                usage.foreign_mounts += 1;
                continue;
            }
            let meta = Entry::from(&stat);
            let directory = meta.directory;
            if name == c".git" && !(directory && self.is_managed_clone(&relative.join(".git"))) {
                usage.contains_git = true;
            }
            *usage = usage.merge(self.account(meta));
            if directory && (strict || !stat_is_dataless(&stat)) {
                let path = relative.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
                let result = self.open_and_walk(dir, name, &stat, &path, depth + 1, usage, strict);
                if strict {
                    result?;
                } else if result.is_err() {
                    usage.unreadable += 1;
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn open_and_walk(
        &self,
        dir: impl std::os::fd::AsFd,
        name: &std::ffi::CStr,
        stat: &Stat,
        relative: &Path,
        depth: usize,
        usage: &mut Usage,
        strict: bool,
    ) -> io::Result<()> {
        if stat_is_dataless(stat) {
            return Err(io::Error::other("directory contents are cloud-only"));
        }
        let child = fsat::open_child(dir, name)?;
        let opened = fstat(&child)?;
        if fsat::key(&opened) != fsat::key(stat) {
            return Err(fsat::replaced());
        }
        if stat_is_dataless(&opened) {
            return Err(io::Error::other("directory contents are cloud-only"));
        }
        self.walk_open(Dir::new(child)?, relative, depth, usage, strict)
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
            let mut own = self.account((&meta).into());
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

#[cfg(target_os = "macos")]
pub(crate) fn stat_is_dataless(stat: &Stat) -> bool {
    util::is_dataless_flag(stat.st_flags)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn stat_is_dataless(_stat: &Stat) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn measure_dir(path: &Path) -> Usage {
        measure(path, &Progress::default(), &AtomicBool::new(false))
    }

    #[test]
    fn opened_measurement_matches_scan_and_survives_a_rename() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("cache");
        fs::create_dir_all(root.join("checkouts/dependency/.git")).unwrap();
        let file = root.join("data");
        fs::write(&file, [42; 8192]).unwrap();
        fs::hard_link(&file, root.join("link")).unwrap();
        symlink(temp.path(), root.join("symlink")).unwrap();
        let identity = crate::scan::Identity::of(&root).unwrap();
        let (target, meta) = fsat::Target::open_with_metadata(&root, &identity).unwrap();
        let measure_path = |managed: &[&str]| {
            measure_with(
                &root,
                managed,
                &Progress::default(),
                &AtomicBool::new(false),
            )
        };
        let managed = ["checkouts"];
        assert_eq!(
            measure_open(target.directory(), &meta, &managed).unwrap(),
            measure_path(&managed),
        );
        assert!(!measure_path(&managed).contains_git);
        assert!(
            measure_open(target.directory(), &meta, &[])
                .unwrap()
                .contains_git
        );
        fs::create_dir(root.join("checkouts/worktree")).unwrap();
        fs::write(root.join("checkouts/worktree/.git"), b"gitdir: elsewhere").unwrap();
        let expected = measure_path(&managed);
        assert!(expected.contains_git);

        fs::rename(&root, temp.path().join("renamed")).unwrap();
        assert!(!target.is_at(&root));
        assert_eq!(
            measure_open(target.directory(), &meta, &managed).unwrap(),
            expected
        );
    }

    #[test]
    #[ignore = "opt-in measurement timing fixture"]
    fn compare_open_measurement_for_representative_trees() {
        for (name, depth, files, fanout) in [
            ("shallow", 1, 128, 1),
            ("wide", 1, 250, 40),
            ("deep", 48, 10, 1),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().join("cache");
            for branch in 0..fanout {
                let mut directory = root.join(branch.to_string());
                for _ in 0..depth {
                    fs::create_dir_all(&directory).unwrap();
                    for file in 0..files {
                        fs::write(directory.join(file.to_string()), b"data").unwrap();
                    }
                    directory.push("child");
                }
            }
            let id = crate::scan::Identity::of(&root).unwrap();
            let (target, meta) = fsat::Target::open_with_metadata(&root, &id).unwrap();
            let started = std::time::Instant::now();
            let path_usage = measure_dir(&root);
            let path_time = started.elapsed();
            let started = std::time::Instant::now();
            let fd_usage = measure_open(target.directory(), &meta, &[]).unwrap();
            eprintln!(
                "{name}: {} files, path {path_time:?}, descriptor {:?}, at most {} descriptors",
                fd_usage.files,
                started.elapsed(),
                depth + 3,
            );
            assert_eq!(path_usage, fd_usage);
        }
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
