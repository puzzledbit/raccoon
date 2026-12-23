//! Read-only "where did my disk go" listing of a directory's children.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;
use rustix::fs::{AtFlags, CWD, Dir, FileType, fstat, statat};
use std::os::unix::ffi::OsStrExt;

use crate::fsat;
use serde::{Deserialize, Serialize};

use crate::size::{self, Progress};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    #[serde(serialize_with = "crate::document::display_path")]
    pub path: PathBuf,
    pub is_dir: bool,
    pub bytes: u64,
    pub files: u64,
    pub newest_mtime: i64,
}

/// Measures every child of `dir`, largest first.
pub fn children(
    dir: &Path,
    progress: &Progress,
    cancel: &AtomicBool,
) -> std::io::Result<Vec<Entry>> {
    let paths: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    let mut entries: Vec<Entry> = paths
        .into_par_iter()
        .filter_map(|path| {
            let meta = fs::symlink_metadata(&path).ok()?;
            let usage = size::measure(&path, progress, cancel);
            Some(Entry {
                is_dir: meta.is_dir(),
                bytes: usage.bytes,
                files: usage.files,
                newest_mtime: usage.newest_mtime,
                path,
            })
        })
        .collect();
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    Ok(entries)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirectoryId {
    device: u64,
    inode: u64,
}

#[derive(Debug, Default)]
pub struct Listing {
    pub identity: Option<DirectoryId>,
    device: Option<u64>,
    pub entries: Arc<[Entry]>,
    pub directories: HashMap<PathBuf, DirectoryId>,
    pub unavailable: HashSet<PathBuf>,
    pub boundary_skips: HashSet<PathBuf>,
    pub incomplete: bool,
}

impl Listing {
    pub fn preload_identity(&self, path: &Path) -> Option<DirectoryId> {
        self.directories
            .get(path)
            .copied()
            .filter(|id| Some(id.device) == self.device)
    }
}

/// Checks that a cached directory still names the same readable directory.
pub fn validate_directory(path: &Path, expected: Option<DirectoryId>) -> io::Result<()> {
    open_directory(path, expected).map(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VolumeUsage {
    pub capacity: u64,
    pub used: u64,
    pub available: u64,
}

impl From<rustix::fs::StatVfs> for VolumeUsage {
    fn from(stat: rustix::fs::StatVfs) -> Self {
        let unit = if stat.f_frsize == 0 {
            stat.f_bsize
        } else {
            stat.f_frsize
        };
        Self::from_blocks(unit, stat.f_blocks, stat.f_bfree, stat.f_bavail)
    }
}

impl VolumeUsage {
    fn from_blocks(unit: u64, blocks: u64, free: u64, available: u64) -> Self {
        let free = free.min(blocks);
        Self {
            capacity: blocks.saturating_mul(unit),
            used: blocks.saturating_sub(free).saturating_mul(unit),
            available: available.min(free).saturating_mul(unit),
        }
    }
}

/// Read capacity for the filesystem that contains the selected directory.
pub fn volume_usage(path: &Path) -> io::Result<VolumeUsage> {
    let (fd, _) = open_directory(path, None)?;
    Ok(rustix::fs::fstatvfs(&fd)?.into())
}

/// Read the current logical size of a regular file without following symlinks.
pub fn logical_file_size(path: &Path) -> io::Result<Option<u64>> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing file name"))?;
    let (fd, _) = open_directory(parent, None)?;
    let stat = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(
        (FileType::from_raw_mode(stat.st_mode) == FileType::RegularFile)
            .then(|| u64::try_from(stat.st_size).unwrap_or_default()),
    )
}

pub(crate) fn open_directory(
    path: &Path,
    expected: Option<DirectoryId>,
) -> io::Result<(rustix::fd::OwnedFd, DirectoryId)> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute directory",
        ));
    }
    let mut fd = fsat::open_child(CWD, "/")?;
    let mut stat = fstat(&fd)?;
    for component in components {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid directory path",
            ));
        };
        let observed = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(observed.st_mode) != FileType::Directory {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory was replaced",
            ));
        }
        if size::stat_is_dataless(&observed) {
            return Err(io::Error::other("directory contents are cloud-only"));
        }
        let next = fsat::open_child(&fd, name).map_err(|error| match error {
            rustix::io::Errno::LOOP | rustix::io::Errno::MLINK | rustix::io::Errno::NOTDIR => {
                io::Error::new(io::ErrorKind::InvalidInput, "directory was replaced")
            }
            other => other.into(),
        })?;
        stat = fstat(&next)?;
        if fsat::key(&stat) != fsat::key(&observed) || size::stat_is_dataless(&stat) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "directory was replaced",
            ));
        }
        fd = next;
    }
    let (device, inode) = fsat::key(&stat);
    let id = DirectoryId { device, inode };
    if expected.is_some_and(|expected| expected != id) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory was replaced",
        ));
    }
    Ok((fd, id))
}

/// Measures through directory descriptors and records identities for cached navigation.
pub fn listing(
    dir: &Path,
    expected: Option<DirectoryId>,
    cancel: &AtomicBool,
    max_rows: Option<(&AtomicBool, usize)>,
) -> io::Result<Listing> {
    measure_listing(dir, expected, cancel, max_rows, false)
}

/// Read-only tree measurement. Keep boundary entries visible without
/// walking into a mounted filesystem or opening cloud-only directories.
pub fn tree_listing(
    dir: &Path,
    expected: Option<DirectoryId>,
    cancel: &AtomicBool,
) -> io::Result<Listing> {
    measure_listing(dir, expected, cancel, None, true)
}

fn measure_listing(
    dir: &Path,
    expected: Option<DirectoryId>,
    cancel: &AtomicBool,
    max_rows: Option<(&AtomicBool, usize)>,
    tree: bool,
) -> io::Result<Listing> {
    let (fd, id) = open_directory(dir, expected)?;
    let mut reader = Dir::read_from(&fd)?;
    let mut children = Vec::new();
    let mut unavailable = HashSet::new();
    while let Some(entry) = reader.read() {
        check_cancelled(cancel)?;
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        if max_rows.is_some_and(|(speculative, limit)| {
            speculative.load(Ordering::Relaxed) && children.len() >= limit
        }) {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "directory exceeds the preload row limit",
            ));
        }
        if let Ok(stat) = statat(&fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            children.push((name.to_owned(), stat));
        } else if tree {
            unavailable.insert(dir.join(std::ffi::OsStr::from_bytes(name.to_bytes())));
        }
    }
    if max_rows.is_some_and(|(speculative, _)| speculative.load(Ordering::Relaxed))
        && children
            .iter()
            .any(|(_, stat)| fsat::key(stat).0 != id.device)
    {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "directory contains a foreign mount",
        ));
    }
    let entries: Vec<_> = children
        .into_par_iter()
        .map(|(name, stat)| {
            let path = dir.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            let (device, inode) = fsat::key(&stat);
            let is_dir = FileType::from_raw_mode(stat.st_mode) == FileType::Directory;
            let boundary_skip =
                tree && (device != id.device || is_dir && size::stat_is_dataless(&stat));
            let usage = if tree && device != id.device {
                size::Usage::default()
            } else {
                size::measure_explore_child(&fd, &name, &stat, cancel)
            };
            let identity =
                (is_dir && !size::stat_is_dataless(&stat)).then_some(DirectoryId { device, inode });
            (
                Entry {
                    path,
                    is_dir,
                    bytes: usage.bytes,
                    files: usage.files,
                    newest_mtime: usage.newest_mtime,
                },
                identity,
                boundary_skip,
                tree && usage.unreadable != 0,
            )
        })
        .collect();
    check_cancelled(cancel)?;
    validate_directory(dir, Some(id))?;
    let mut result = Listing {
        identity: Some(id),
        device: Some(id.device),
        ..Listing::default()
    };
    let mut rows = Vec::with_capacity(entries.len() + unavailable.len());
    rows.extend(unavailable.iter().map(|path| Entry {
        path: path.clone(),
        is_dir: false,
        bytes: 0,
        files: 0,
        newest_mtime: 0,
    }));
    for (entry, identity, boundary_skip, incomplete) in entries {
        if boundary_skip {
            result.boundary_skips.insert(entry.path.clone());
        }
        if incomplete {
            unavailable.insert(entry.path.clone());
        }
        if let Some(identity) = identity {
            result.directories.insert(entry.path.clone(), identity);
        }
        rows.push(entry);
    }
    rows.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    result.entries = rows.into();
    result.incomplete = !unavailable.is_empty();
    result.unavailable = unavailable;
    Ok(result)
}

/// A globally ranked listing of regular file paths, with totals before limiting.
#[derive(Debug)]
pub struct FileReport {
    pub entries: Vec<Entry>,
    pub total_bytes: u64,
    pub total_files: usize,
    pub incomplete: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum EntryOrder {
    #[default]
    Size,
    Modified,
    Name,
}

impl EntryOrder {
    pub fn rank(self, bytes: u64, modified: i64) -> Reverse<i128> {
        Reverse(match self {
            Self::Size => i128::from(bytes),
            Self::Modified => i128::from(modified),
            Self::Name => 0,
        })
    }
}

struct FileWalk<'a> {
    largest: BinaryHeap<(Reverse<i128>, PathBuf, u64, i64)>,
    order: EntryOrder,
    matches: &'a dyn Fn(&Path, u64, i64) -> bool,
    total_bytes: u64,
    total_files: usize,
    incomplete: bool,
    device: u64,
    limit: usize,
    cancel: &'a AtomicBool,
}

/// Search below a canonical root. An absent depth searches recursively,
/// subject to the filesystem walker's nesting guard.
pub fn largest_files(
    root: &Path,
    max_depth: Option<u8>,
    limit: usize,
    cancel: &AtomicBool,
) -> io::Result<FileReport> {
    search_files(
        root,
        max_depth,
        limit,
        cancel,
        EntryOrder::Size,
        |_, _, _| true,
    )
}

pub fn search_files(
    root: &Path,
    max_depth: Option<u8>,
    limit: usize,
    cancel: &AtomicBool,
    order: EntryOrder,
    matches: impl Fn(&Path, u64, i64) -> bool,
) -> io::Result<FileReport> {
    let (fd, identity) = open_directory(root, None)?;
    let mut walk = FileWalk {
        largest: BinaryHeap::new(),
        order,
        matches: &matches,
        total_bytes: 0,
        total_files: 0,
        incomplete: false,
        device: identity.device,
        limit,
        cancel,
    };
    walk.visit(Dir::new(fd)?, root, 1, max_depth.map(usize::from))?;
    check_cancelled(cancel)?;
    validate_directory(root, Some(identity))?;
    Ok(FileReport {
        entries: walk
            .largest
            .into_sorted_vec()
            .into_iter()
            .map(|(_, path, bytes, newest_mtime)| Entry {
                path,
                is_dir: false,
                bytes,
                files: 1,
                newest_mtime,
            })
            .collect(),
        total_bytes: walk.total_bytes,
        total_files: walk.total_files,
        incomplete: walk.incomplete,
    })
}

impl FileWalk<'_> {
    fn visit(
        &mut self,
        mut dir: Dir,
        path: &Path,
        depth: usize,
        max_depth: Option<usize>,
    ) -> io::Result<()> {
        while let Some(entry) = dir.read() {
            check_cancelled(self.cancel)?;
            let entry = entry?;
            let name = entry.file_name();
            if name == c"." || name == c".." {
                continue;
            }
            let fd = dir.fd()?;
            let Ok(stat) = statat(fd, name, AtFlags::SYMLINK_NOFOLLOW) else {
                self.incomplete = true;
                continue;
            };
            if fsat::key(&stat).0 != self.device {
                continue;
            }
            let child_path = path.join(std::ffi::OsStr::from_bytes(name.to_bytes()));
            match FileType::from_raw_mode(stat.st_mode) {
                FileType::RegularFile => self.record(child_path, &stat),
                FileType::Directory
                    if !size::stat_is_dataless(&stat)
                        && max_depth.is_none_or(|max| depth < max) =>
                {
                    if depth >= fsat::MAX_DEPTH {
                        self.incomplete = true;
                        continue;
                    }
                    let result = (|| {
                        let child = fsat::open_child(fd, name)?;
                        let opened = fstat(&child)?;
                        if fsat::key(&opened) != fsat::key(&stat) || size::stat_is_dataless(&opened)
                        {
                            return Err(io::Error::other("directory changed during measurement"));
                        }
                        self.visit(Dir::new(child)?, &child_path, depth + 1, max_depth)
                    })();
                    if result.is_err() {
                        check_cancelled(self.cancel)?;
                        self.incomplete = true;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn record(&mut self, path: PathBuf, stat: &rustix::fs::Stat) {
        let (bytes, mtime) = size::file_stat(stat);
        if !(self.matches)(&path, bytes, mtime) {
            return;
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.total_files += 1;
        let candidate = (self.order.rank(bytes, mtime), path, bytes, mtime);
        if self.largest.len() < self.limit {
            self.largest.push(candidate);
        } else if let Some(mut worst) = self.largest.peek_mut()
            && candidate < *worst
        {
            *worst = candidate;
        }
    }
}

fn check_cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "measurement cancelled",
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn volume_totals_keep_reserved_blocks_out_of_available_space() {
        let usage = VolumeUsage::from_blocks(1024, 100, 60, 50);
        assert_eq!(
            usage,
            VolumeUsage {
                capacity: 102_400,
                used: 40_960,
                available: 51_200
            }
        );
        let temp = tempfile::tempdir().unwrap();
        let live = volume_usage(&temp.path().canonicalize().unwrap()).unwrap();
        assert!(live.capacity > 0);
        assert!(live.used.saturating_add(live.available) <= live.capacity);
    }

    #[test]
    fn inspector_reads_logical_size_without_following_symlinks() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let file = root.join("sparse");
        fs::File::create(&file).unwrap().set_len(1_048_576).unwrap();
        assert_eq!(logical_file_size(&file).unwrap(), Some(1_048_576));
        let alias = root.join("alias");
        std::os::unix::fs::symlink(file, &alias).unwrap();
        assert_eq!(logical_file_size(&alias).unwrap(), None);
    }

    #[test]
    fn recursive_search_filters_and_orders_before_applying_the_limit() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::write(root.join("ignored.bin"), vec![9; 100_000]).unwrap();
        fs::write(root.join("b.zip"), vec![1; 20_000]).unwrap();
        fs::write(root.join("a.zip"), vec![2; 10_000]).unwrap();
        let zip = |path: &Path, _, _| path.extension().is_some_and(|e| e == "zip");
        let cancel = AtomicBool::new(false);
        for (order, expected) in [(EntryOrder::Size, "b.zip"), (EntryOrder::Name, "a.zip")] {
            let report = search_files(&root, None, 1, &cancel, order, zip).unwrap();
            assert_eq!(report.total_files, 2);
            assert_eq!(report.entries.len(), 1);
            assert!(report.entries[0].path.ends_with(expected));
        }
    }

    #[test]
    fn tui_listing_matches_accounting_and_rejects_replacements() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let child = root.join("child");
        fs::create_dir(&child).unwrap();
        fs::write(child.join("file"), vec![1; 1_000]).unwrap();
        fs::hard_link(child.join("file"), child.join("link")).unwrap();
        let cancel = AtomicBool::new(false);
        let measured = listing(&dir.path().canonicalize().unwrap(), None, &cancel, None).unwrap();
        let ordinary = children(&root, &Progress::default(), &cancel).unwrap();
        assert_eq!(&*measured.entries, &ordinary);
        let expected = measured.preload_identity(&child).unwrap();
        fs::rename(&child, dir.path().join("moved")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("moved"), &child).unwrap();
        assert!(validate_directory(&child, Some(expected)).is_err());
        assert!(listing(&child, Some(expected), &cancel, None).is_err());
        let alias = root.join("alias");
        std::os::unix::fs::symlink(&root, &alias).unwrap();
        assert!(validate_directory(&alias.join("moved"), Some(expected)).is_err());
    }

    #[test]
    fn tui_listing_rejects_oversized_and_cancelled_preloads() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("file"), b"bytes").unwrap();
        let cancel = AtomicBool::new(false);
        let speculative = AtomicBool::new(true);
        assert_eq!(
            listing(
                &dir.path().canonicalize().unwrap(),
                None,
                &cancel,
                Some((&speculative, 0))
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::WouldBlock
        );
        speculative.store(false, Ordering::Relaxed);
        assert!(
            listing(
                &dir.path().canonicalize().unwrap(),
                None,
                &cancel,
                Some((&speculative, 0))
            )
            .is_ok()
        );
        cancel.store(true, Ordering::Relaxed);
        assert_eq!(
            listing(&dir.path().canonicalize().unwrap(), None, &cancel, None)
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
    }

    #[test]
    fn lists_children_largest_first() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("big")).unwrap();
        fs::write(dir.path().join("big/f"), vec![0u8; 100_000]).unwrap();
        fs::write(dir.path().join("small"), b"x").unwrap();
        let entries = children(dir.path(), &Progress::default(), &AtomicBool::new(false)).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].path.ends_with("big") && entries[0].is_dir);
        assert!(entries[0].bytes > entries[1].bytes);
    }
}
