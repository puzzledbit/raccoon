//! Explicit, read-only discovery of byte-identical regular files.

use std::collections::{BTreeMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, fstat, openat, statat};
use sha2::{Digest, Sha256};

use crate::{explore, fsat, size};

const MAX_CANDIDATES: usize = 25_000;
const READ_BUDGET: u64 = 8 * 1024 * 1024 * 1024;
const CHUNK: usize = 8192;

#[derive(Debug, Clone, serde::Serialize)]
pub struct Group {
    pub logical_bytes: u64,
    pub paths: Vec<PathBuf>,
    /// Modification times in the same order as paths.
    pub modified: Vec<i64>,
    /// Allocation reported for copies other than the first. Shared blocks
    /// and links outside the scan may reduce actual savings.
    pub extra_allocated_bytes: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Report {
    pub groups: Vec<Group>,
    pub considered: usize,
    pub bytes_read: u64,
    pub candidate_limit: bool,
    pub read_limit: bool,
    pub unavailable: bool,
}

/// Verify two distinct regular files using fresh no-follow descriptors and
/// full timestamp checks. Used only after explicit human duplicate/archive review.
pub fn verify_copy(
    left: &Path,
    expected_left: &crate::scan::Identity,
    right: &Path,
    expected_right: &crate::scan::Identity,
) -> io::Result<()> {
    verify_copy_with_progress(
        left,
        expected_left,
        right,
        expected_right,
        &AtomicBool::new(false),
        None,
    )
}

pub fn verify_copy_with_progress(
    left: &Path,
    expected_left: &crate::scan::Identity,
    right: &Path,
    expected_right: &crate::scan::Identity,
    cancel: &AtomicBool,
    progress: Option<&AtomicU64>,
) -> io::Result<()> {
    check_cancelled(cancel)?;
    if crate::scan::Identity::of(left)? != *expected_left
        || crate::scan::Identity::of(right)? != *expected_right
        || expected_left.same_object(expected_right)
    {
        return Err(io::Error::other(
            "Copy or keeper changed, or both names identify the same file",
        ));
    }
    let a = inspect(left, expected_left.dev)?;
    let b = inspect(right, expected_right.dev)?;
    let mut reader = Reader {
        remaining: u64::MAX,
        cancel,
        bytes_read: 0,
        limit_hit: false,
        progress,
    };
    if a.stamp.length != b.stamp.length || !reader.equal(&a, &b)? {
        return Err(io::Error::other("Files are no longer byte-identical"));
    }
    let left_file = a.open()?;
    let right_file = b.open()?;
    crate::file_copy::verify_metadata(&left_file, &right_file)?;
    a.verify(&left_file)?;
    b.verify(&right_file)?;
    Ok(())
}

impl Report {
    pub const fn incomplete(&self) -> bool {
        self.candidate_limit || self.read_limit || self.unavailable
    }

    pub fn limits(&self) -> impl Iterator<Item = &'static str> {
        [
            (self.candidate_limit, "25,000-file limit"),
            (self.read_limit, "8 GiB read limit"),
            (self.unavailable, "unavailable or changed files"),
        ]
        .into_iter()
        .filter_map(|(hit, label)| hit.then_some(label))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stamp {
    identity: (u64, u64),
    length: u64,
    modified: (i128, i128),
    changed: (i128, i128),
}

impl Stamp {
    fn read(stat: &Stat, device: u64) -> io::Result<Self> {
        let identity = fsat::key(stat);
        if identity.0 != device
            || FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
            || size::stat_is_dataless(stat)
        {
            return Err(io::Error::other("not a local regular file"));
        }
        Ok(Self {
            identity,
            length: u64::try_from(stat.st_size).unwrap_or_default(),
            modified: (stat.st_mtime.into(), stat.st_mtime_nsec.into()),
            changed: (stat.st_ctime.into(), stat.st_ctime_nsec.into()),
        })
    }
}

struct Candidate {
    path: PathBuf,
    stamp: Stamp,
    allocated: u64,
}

fn inspect(path: &Path, device: u64) -> io::Result<Candidate> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("missing name"))?;
    let (parent, _) = explore::open_directory(parent, None)?;
    let stat = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(Candidate {
        path: path.to_owned(),
        stamp: Stamp::read(&stat, device)?,
        allocated: size::file_stat(&stat).0,
    })
}

impl Candidate {
    fn open(&self) -> io::Result<File> {
        let parent = self
            .path
            .parent()
            .ok_or_else(|| io::Error::other("missing parent"))?;
        let name = self
            .path
            .file_name()
            .ok_or_else(|| io::Error::other("missing name"))?;
        let (parent, _) = explore::open_directory(parent, None)?;
        let observed = statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if Stamp::read(&observed, self.stamp.identity.0)? != self.stamp {
            return Err(io::Error::other("file changed before reading"));
        }
        let fd = openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        )?;
        let file = File::from(fd);
        self.verify(&file)?;
        Ok(file)
    }

    fn verify(&self, file: &File) -> io::Result<()> {
        if Stamp::read(&fstat(file)?, self.stamp.identity.0)? != self.stamp {
            return Err(io::Error::other("file changed during reading"));
        }
        Ok(())
    }
}

fn check_cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "duplicate scan cancelled",
        ));
    }
    Ok(())
}

struct Reader<'a> {
    progress: Option<&'a AtomicU64>,
    remaining: u64,
    cancel: &'a AtomicBool,
    bytes_read: u64,
    limit_hit: bool,
}

impl Reader<'_> {
    fn read(&mut self, file: &mut File, buffer: &mut [u8]) -> io::Result<()> {
        check_cancelled(self.cancel)?;
        self.remaining = self
            .remaining
            .checked_sub(buffer.len() as u64)
            .ok_or_else(|| {
                self.remaining = 0;
                self.limit_hit = true;
                io::Error::other("duplicate scan hit its read budget")
            })?;
        let mut rest = buffer;
        while !rest.is_empty() {
            check_cancelled(self.cancel)?;
            match file.read(rest) {
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(count) => {
                    self.bytes_read += count as u64;
                    if let Some(progress) = self.progress {
                        progress.fetch_add(count as u64, Ordering::Relaxed);
                    }
                    rest = &mut rest[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn hash(&mut self, candidate: &Candidate) -> io::Result<[u8; 32]> {
        let mut file = candidate.open()?;
        let mut digest = Sha256::new();
        let mut buffer = [0; CHUNK];
        let mut remaining = candidate.stamp.length;
        while remaining > 0 {
            let count = usize::try_from(remaining).unwrap_or(CHUNK).min(CHUNK);
            self.read(&mut file, &mut buffer[..count])?;
            digest.update(&buffer[..count]);
            remaining -= count as u64;
        }
        candidate.verify(&file)?;
        Ok(digest.finalize().into())
    }

    fn equal(&mut self, left: &Candidate, right: &Candidate) -> io::Result<bool> {
        let (mut left_file, mut right_file) = (left.open()?, right.open()?);
        let (mut a, mut b) = ([0; CHUNK], [0; CHUNK]);
        let mut remaining = left.stamp.length;
        while remaining > 0 {
            let count = usize::try_from(remaining).unwrap_or(CHUNK).min(CHUNK);
            self.read(&mut left_file, &mut a[..count])?;
            self.read(&mut right_file, &mut b[..count])?;
            if a[..count] != b[..count] {
                return Ok(false);
            }
            remaining -= count as u64;
        }
        left.verify(&left_file)?;
        right.verify(&right_file)?;
        Ok(true)
    }
}

/// Search an explicitly chosen canonical root. Progress counts hashed candidates.
pub fn discover(
    root: &Path,
    min_size: u64,
    cancel: &AtomicBool,
    progress: &AtomicUsize,
) -> io::Result<Report> {
    discover_with_progress(root, min_size, cancel, progress, None)
}

pub fn discover_with_progress(
    root: &Path,
    min_size: u64,
    cancel: &AtomicBool,
    progress: &AtomicUsize,
    bytes: Option<&AtomicU64>,
) -> io::Result<Report> {
    let (root_fd, identity) = explore::open_directory(root, None)?;
    let device = fsat::key(&fstat(&root_fd)?).0;
    let listing = explore::largest_files(root, None, MAX_CANDIDATES, cancel)?;
    let mut report = Report {
        considered: listing.entries.len(),
        candidate_limit: listing.total_files > MAX_CANDIDATES,
        unavailable: listing.incomplete,
        ..Report::default()
    };
    let mut seen = HashSet::new();
    let mut by_size = BTreeMap::<_, Vec<_>>::new();
    for entry in listing.entries {
        check_cancelled(cancel)?;
        match inspect(&entry.path, device) {
            Ok(candidate) if candidate.stamp.length >= min_size => {
                if seen.insert(candidate.stamp.identity) {
                    by_size
                        .entry(candidate.stamp.length)
                        .or_default()
                        .push(candidate);
                }
            }
            Ok(_) => {}
            Err(_) => report.unavailable = true,
        }
    }
    let mut reader = Reader {
        progress: bytes,
        remaining: READ_BUDGET,
        cancel,
        bytes_read: 0,
        limit_hit: false,
    };
    for (logical_bytes, candidates) in by_size.into_iter().rev() {
        if reader.remaining == 0 {
            reader.limit_hit = true;
            break;
        }
        if candidates.len() < 2 {
            continue;
        }
        let mut groups = BTreeMap::<_, Vec<Vec<Candidate>>>::new();
        for candidate in candidates {
            check_cancelled(cancel)?;
            if reader.limit_hit {
                break;
            }
            let Ok(hash) = reader.hash(&candidate) else {
                report.unavailable |= !reader.limit_hit;
                continue;
            };
            progress.fetch_add(1, Ordering::Relaxed);
            let matching_hash = groups.entry(hash).or_default();
            let mut matched = None;
            for (index, group) in matching_hash.iter().enumerate() {
                match reader.equal(&group[0], &candidate) {
                    Ok(true) => {
                        matched = Some(index);
                        break;
                    }
                    Ok(false) => {}
                    Err(_) => report.unavailable |= !reader.limit_hit,
                }
            }
            if let Some(index) = matched {
                matching_hash[index].push(candidate);
            } else {
                matching_hash.push(vec![candidate]);
            }
        }
        for mut group in groups.into_values().flatten() {
            group.retain(|candidate| {
                let valid = inspect(&candidate.path, device)
                    .is_ok_and(|current| current.stamp == candidate.stamp);
                report.unavailable |= !valid;
                valid
            });
            if group.len() > 1 {
                group.sort_unstable_by(|a, b| a.path.cmp(&b.path));
                report.groups.push(Group {
                    logical_bytes,
                    modified: group
                        .iter()
                        .map(|item| i64::try_from(item.stamp.modified.0).unwrap_or_default())
                        .collect(),
                    extra_allocated_bytes: group
                        .iter()
                        .skip(1)
                        .map(|item| item.allocated)
                        .fold(0_u64, u64::saturating_add),
                    paths: group.into_iter().map(|item| item.path).collect(),
                });
            }
        }
    }
    check_cancelled(cancel)?;
    explore::open_directory(root, Some(identity))?;
    report.bytes_read = reader.bytes_read;
    report.read_limit = reader.limit_hit;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;

    #[test]
    fn separates_equal_sizes_and_collapses_hard_links() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::write(root.join("a"), b"duplicate").unwrap();
        fs::write(root.join("b"), b"duplicate").unwrap();
        fs::write(root.join("different"), b"different").unwrap();
        fs::hard_link(root.join("a"), root.join("alias")).unwrap();
        symlink(root.join("a"), root.join("link")).unwrap();
        let report = discover(&root, 1, &AtomicBool::new(false), &AtomicUsize::new(0)).unwrap();
        assert!(!report.incomplete());
        assert_eq!(report.groups.len(), 1);
        assert_eq!(report.groups[0].logical_bytes, 9);
        assert_eq!(report.groups[0].paths.len(), 2);
        assert!(report.groups[0].paths.contains(&root.join("b")));
    }

    #[test]
    fn rejects_replacement_and_cancels() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let path = root.join("file");
        fs::write(&path, b"first").unwrap();
        let (fd, _) = explore::open_directory(&root, None).unwrap();
        let candidate = inspect(&path, fsat::key(&fstat(&fd).unwrap()).0).unwrap();
        fs::rename(&path, root.join("old")).unwrap();
        fs::write(&path, b"first").unwrap();
        assert!(candidate.open().is_err());
        let error = discover(&root, 1, &AtomicBool::new(true), &AtomicUsize::new(0)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    }
}
