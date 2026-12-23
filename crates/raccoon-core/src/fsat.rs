//! Removal through directory file descriptors.
//!
//! A path is only resolved once, when the item is opened. From then on
//! every step goes through file descriptors, so another process that swaps
//! the item or one of its parents for a symlink or another directory after
//! raccoon checked it causes a [`Replaced`] error, never a removal
//! somewhere else.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use rustix::fs::{AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;

use crate::scan::Identity;

/// The item at a path is not (or no longer) the one raccoon checked.
#[derive(Debug)]
pub struct Replaced;

impl std::fmt::Display for Replaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("item was replaced or moved before it could be removed")
    }
}

impl std::error::Error for Replaced {}

pub fn replaced() -> io::Error {
    io::Error::other(Replaced)
}

/// Whether `error` came from a failed identity check (nothing was removed).
pub fn is_replaced(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(<dyn std::error::Error + Send + Sync>::is::<Replaced>)
}

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// Passes over one directory before giving up on a writer that keeps
/// adding entries while it is being emptied.
const MAX_PASSES: usize = 64;

/// Nesting depth at which deletion stops. Removal recurses once per level
/// (one fd and one stack frame each); this keeps it well inside the 2 MiB
/// stack of the threads the MCP and web servers run it on.
pub(crate) const MAX_DEPTH: usize = 512;

/// A directory or regular file opened without following symlinks and checked against the
/// identity raccoon measured, together with the parent it was opened from.
#[derive(Debug)]
pub struct Target {
    parent: OwnedFd,
    name: OsString,
    dir: OwnedFd,
    dev: u64,
    ino: u64,
}

impl Target {
    /// Opens the file or directory at `path` and checks it is `expected`.
    ///
    /// Parents are resolved normally; only the opened directory's identity
    /// matters, so a swapped parent leads to [`Replaced`], not elsewhere.
    pub fn open(path: &Path, expected: &Identity) -> io::Result<Self> {
        Self::open_with_metadata(path, expected).map(|(target, _)| target)
    }

    pub(crate) fn open_with_metadata(
        path: &Path,
        expected: &Identity,
    ) -> io::Result<(Self, std::fs::Metadata)> {
        let (parent_path, name) = split(path)?;
        let parent = open_dir(parent_path).map_err(gone_is_replaced)?;
        #[cfg(target_os = "macos")]
        {
            let stat = rustix::fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
                .map_err(gone_is_replaced)?;
            if crate::util::is_dataless_flag(stat.st_flags) {
                return Err(io::Error::other("directory contents are cloud-only"));
            }
        }
        // NONBLOCK prevents a raced-in FIFO from blocking. Only regular
        // files and directories survive the metadata check below.
        let dir = rustix::fs::openat(
            &parent,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|e| match e {
            // A symlink (ELOOP; EMLINK on some BSDs), a non-directory, or
            // nothing at all where the checked directory was.
            Errno::LOOP | Errno::MLINK | Errno::NOTDIR | Errno::NOENT => replaced(),
            e => e.into(),
        })?;
        // std's metadata on a dup of the fd, so the creation time comes
        // from the same call (statx on Linux) as `Identity::of`.
        let metadata = File::from(dir.try_clone()?).metadata()?;
        if !(metadata.is_dir() || metadata.is_file()) {
            return Err(replaced());
        }
        let found = Identity::from_metadata(&metadata);
        if !expected.same_object(&found) {
            return Err(replaced());
        }
        let target = Self {
            parent,
            name: name.to_owned(),
            dir,
            dev: found.dev,
            ino: found.ino,
        };
        Ok((target, metadata))
    }

    pub(crate) fn directory(&self) -> BorrowedFd<'_> {
        self.dir.as_fd()
    }

    pub(crate) fn parent(&self) -> BorrowedFd<'_> {
        self.parent.as_fd()
    }

    /// Deletes the directory tree. Everything inside is removed through the
    /// opened directory; symlinks inside are removed, never followed.
    pub fn delete(self) -> io::Result<()> {
        // General files are Trash-only; this API still deletes trees only.
        if !File::from(self.dir.try_clone()?).metadata()?.is_dir() {
            return Err(io::Error::other("regular files must be moved to Trash"));
        }
        // An open directory can be removed on macOS and Linux; keeping the
        // fd lets the final check compare against the same inode.
        empty(&self.dir, self.dev, 0)?;
        // The tree is gone. If the name now points somewhere else, the
        // contents were removed but the (empty) directory was moved.
        if !self.still_named()? {
            return Err(io::Error::other(
                "item was moved during removal; its contents were removed",
            ));
        }
        rustix::fs::unlinkat(&self.parent, self.name.as_os_str(), AtFlags::REMOVEDIR)?;
        Ok(())
    }

    /// Moves the directory into `dest_dir` as `dest_name`, refusing to
    /// overwrite. If what arrived is not the checked directory, it is moved
    /// back and [`Replaced`] is returned.
    pub fn move_into(self, dest_dir: &Path, dest_name: &OsStr) -> io::Result<()> {
        let dest = open_dir(dest_dir)?;
        rustix::fs::renameat_with(
            &self.parent,
            self.name.as_os_str(),
            &dest,
            dest_name,
            RenameFlags::NOREPLACE,
        )?;
        // Something has been moved into `dest_dir` now; if it cannot be
        // checked or put back, say where it is.
        let stranded = |e: Errno| {
            io::Error::other(format!(
                "item changed during removal and was left at {}: {}",
                dest_dir.join(dest_name).display(),
                io::Error::from(e)
            ))
        };
        let arrived =
            rustix::fs::statat(&dest, dest_name, AtFlags::SYMLINK_NOFOLLOW).map_err(stranded)?;
        if key(&arrived) != (self.dev, self.ino) {
            rustix::fs::renameat_with(
                &dest,
                dest_name,
                &self.parent,
                self.name.as_os_str(),
                RenameFlags::NOREPLACE,
            )
            .map_err(stranded)?;
            return Err(replaced());
        }
        Ok(())
    }

    /// Whether `path`'s entry in the parent is still this directory.
    pub(crate) fn still_named(&self) -> io::Result<bool> {
        match rustix::fs::statat(
            &self.parent,
            self.name.as_os_str(),
            AtFlags::SYMLINK_NOFOLLOW,
        ) {
            Ok(st) => Ok(key(&st) == (self.dev, self.ino)),
            Err(Errno::NOENT) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    /// Whether `path`, resolved as a path-based API would resolve it, names
    /// the checked directory (dev and inode).
    pub fn is_at(&self, path: &Path) -> bool {
        std::fs::symlink_metadata(path).is_ok_and(|m| (m.dev(), m.ino()) == (self.dev, self.ino))
    }
}

/// Renames `from` to `to`, failing with `AlreadyExists` instead of
/// replacing anything at `to`. There is no check-then-rename fallback for
/// file systems without support: those get an error.
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    rustix::fs::renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE).map_err(|e| match e {
        Errno::EXIST | Errno::NOTEMPTY => {
            io::Error::new(io::ErrorKind::AlreadyExists, "original path is occupied")
        }
        // renameat2 reports flags the file system does not support as
        // EINVAL (Linux); macOS reports it as ENOTSUP, or EINVAL on exFAT.
        // A genuinely invalid request (moving a directory into itself) is
        // reported the same way; raccoon never makes one.
        Errno::INVAL | Errno::NOTSUP | Errno::NOSYS => io::Error::new(
            io::ErrorKind::Unsupported,
            "this file system cannot rename without overwriting; restore the item by hand",
        ),
        e => e.into(),
    })
}

/// Device and inode of a `stat` result, converted the way std's
/// `MetadataExt::{dev, ino}` convert them (`dev_t` is `i32` on macOS), so
/// they compare equal with [`Identity`] values.
#[allow(clippy::cast_sign_loss, clippy::unnecessary_cast)]
pub(crate) fn key(st: &Stat) -> (u64, u64) {
    (st.st_dev as u64, st.st_ino as u64)
}

pub(crate) fn open_child(
    dir: impl AsFd,
    name: impl rustix::path::Arg,
) -> rustix::io::Result<OwnedFd> {
    rustix::fs::openat(dir, name, DIR_FLAGS, Mode::empty())
}

fn split(path: &Path) -> io::Result<(&Path, &OsStr)> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "path has no parent directory");
    let name = path.file_name().ok_or_else(invalid)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(invalid)?;
    Ok((parent, name))
}

fn open_dir(path: &Path) -> rustix::io::Result<OwnedFd> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

fn gone_is_replaced(e: Errno) -> io::Error {
    match e {
        Errno::NOENT | Errno::NOTDIR => replaced(),
        e => e.into(),
    }
}

/// Removes everything inside the directory `dir`. Entries are listed,
/// removed, and the directory is listed again until it is empty, so
/// removing while reading cannot skip entries. Directories on another
/// device than `dev` (a mount point that appeared after the check) stop
/// the removal instead of being emptied.
fn empty(dir: &OwnedFd, dev: u64, depth: usize) -> io::Result<()> {
    if depth >= MAX_DEPTH {
        return Err(io::Error::other(format!(
            "item is nested more than {MAX_DEPTH} levels deep; removal stopped"
        )));
    }
    for _ in 0..MAX_PASSES {
        let names = list(dir)?;
        if names.is_empty() {
            return Ok(());
        }
        for name in &names {
            remove_entry(dir, name, dev, depth)?;
        }
    }
    Err(io::Error::other(
        "directory kept changing while it was being removed",
    ))
}

fn list(dir: &OwnedFd) -> io::Result<Vec<CString>> {
    let mut names = Vec::new();
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        if name != c"." && name != c".." {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

fn remove_entry(dir: &OwnedFd, name: &CStr, dev: u64, depth: usize) -> io::Result<()> {
    let st = match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    let result = if FileType::from_raw_mode(st.st_mode) == FileType::Directory {
        // O_NOFOLLOW: a directory swapped for a symlink after the stat is
        // an error here, never followed. The opened directory itself is
        // checked, so one renamed or mounted over in between is caught too.
        let sub = open_child(dir, name)?;
        let opened = key(&rustix::fs::fstat(&sub)?);
        if opened.0 != dev {
            return Err(io::Error::other(
                "a directory on another file system (a mount point) is inside the item; removal stopped",
            ));
        }
        if opened != key(&st) {
            return Err(io::Error::other(
                "a directory inside the item changed during removal; removal stopped",
            ));
        }
        empty(&sub, dev, depth + 1)?;
        drop(sub);
        rustix::fs::unlinkat(dir.as_fd(), name, AtFlags::REMOVEDIR)
    } else {
        rustix::fs::unlinkat(dir.as_fd(), name, AtFlags::empty())
    };
    match result {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;

    use super::*;

    fn id(path: &Path) -> Identity {
        Identity::of(path).unwrap()
    }

    /// A temp root (canonical, so macOS /var -> /private/var does not
    /// matter) with `victim/f` in it.
    fn world() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let victim = root.join("victim");
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("f"), b"x").unwrap();
        (dir, root, victim)
    }

    fn delete(path: &Path, expected: &Identity) -> io::Result<()> {
        Target::open(path, expected)?.delete()
    }

    #[test]
    fn item_swapped_for_symlink_is_not_followed() {
        let (_d, root, victim) = world();
        let outside = root.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("keep"), b"x").unwrap();
        let checked = id(&victim);
        fs::rename(&victim, root.join("moved")).unwrap();
        symlink(&outside, &victim).unwrap();

        let err = delete(&victim, &checked).unwrap_err();
        assert!(is_replaced(&err), "{err}");
        assert!(outside.join("keep").exists());
        assert!(root.join("moved/f").exists());
    }

    #[test]
    fn item_replaced_by_another_directory_is_left_alone() {
        let (_d, root, victim) = world();
        let checked = id(&victim);
        fs::rename(&victim, root.join("moved")).unwrap();
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("decoy"), b"x").unwrap();

        let err = delete(&victim, &checked).unwrap_err();
        assert!(is_replaced(&err), "{err}");
        assert!(victim.join("decoy").exists());
        assert!(root.join("moved/f").exists());
    }

    #[test]
    fn swapped_parent_cannot_redirect_the_removal() {
        let (_d, root, _) = world();
        let parent = root.join("a");
        fs::create_dir_all(parent.join("victim")).unwrap();
        let item = parent.join("victim");
        let checked = id(&item);
        // `a` becomes a symlink to `other`, which has its own `victim`.
        fs::rename(&parent, root.join("a-real")).unwrap();
        fs::create_dir_all(root.join("other/victim")).unwrap();
        fs::write(root.join("other/victim/keep"), b"x").unwrap();
        symlink(root.join("other"), &parent).unwrap();

        let err = delete(&item, &checked).unwrap_err();
        assert!(is_replaced(&err), "{err}");
        assert!(root.join("other/victim/keep").exists());
        assert!(root.join("a-real/victim").exists());
    }

    #[test]
    fn vanished_or_non_directory_items_are_replaced_errors() {
        let (_d, root, victim) = world();
        let checked = id(&victim);
        fs::remove_dir_all(&victim).unwrap();
        assert!(is_replaced(&delete(&victim, &checked).unwrap_err()));
        fs::write(&victim, b"now a file").unwrap();
        assert!(is_replaced(&delete(&victim, &checked).unwrap_err()));
        assert!(victim.exists());
        let gone_parent = root.join("nope/victim");
        assert!(is_replaced(&delete(&gone_parent, &checked).unwrap_err()));
    }

    #[test]
    fn symlinks_inside_the_tree_are_removed_not_followed() {
        let (_d, root, victim) = world();
        let outside = root.join("outside");
        fs::create_dir_all(outside.join("deep")).unwrap();
        fs::write(outside.join("deep/keep"), b"x").unwrap();
        fs::write(root.join("keep-file"), b"x").unwrap();
        fs::create_dir_all(victim.join("sub/subsub")).unwrap();
        symlink(&outside, victim.join("sub/link-dir")).unwrap();
        symlink(root.join("keep-file"), victim.join("sub/subsub/link-file")).unwrap();
        symlink(root.join("missing"), victim.join("dangling")).unwrap();

        delete(&victim, &id(&victim)).unwrap();
        assert!(fs::symlink_metadata(&victim).is_err());
        assert!(outside.join("deep/keep").exists());
        assert!(root.join("keep-file").exists());
    }

    #[test]
    fn large_deep_tree_is_removed_completely() {
        let (_d, root, victim) = world();
        let mut dir = victim.clone();
        for depth in 0..100 {
            dir = dir.join(format!("d{depth}"));
            fs::create_dir(&dir).unwrap();
            for n in 0..20 {
                let file = dir.join(format!("f{n}"));
                fs::write(&file, b"data").unwrap();
                if n % 5 == 0 {
                    fs::set_permissions(&file, fs::Permissions::from_mode(0o444)).unwrap();
                }
            }
            fs::create_dir(dir.join("empty")).unwrap();
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            fs::write(victim.join(OsStr::from_bytes(b"not-utf8-\xff")), b"x").unwrap();
        }

        delete(&victim, &id(&victim)).unwrap();
        assert!(fs::symlink_metadata(&victim).is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }

    #[test]
    fn nesting_past_the_depth_limit_stops_the_removal() {
        let (_d, root, victim) = world();
        // Built through descriptors: the path would exceed PATH_MAX.
        let mut fd = open_dir(&victim).unwrap();
        for _ in 0..=MAX_DEPTH {
            rustix::fs::mkdirat(&fd, "d", Mode::RWXU).unwrap();
            fd = rustix::fs::openat(&fd, "d", DIR_FLAGS, Mode::empty()).unwrap();
        }
        drop(fd);
        let err = delete(&victim, &id(&victim)).unwrap_err();
        assert!(err.to_string().contains("levels deep"), "{err}");
        assert!(!is_replaced(&err));
        assert!(root.join("victim/d").exists());
    }

    #[test]
    fn move_into_puts_back_what_was_swapped_in() {
        let (_d, root, victim) = world();
        let trash = root.join("trash");
        fs::create_dir(&trash).unwrap();
        let target = Target::open(&victim, &id(&victim)).unwrap();
        // Swap after the check: the name now holds a decoy.
        fs::rename(&victim, root.join("moved")).unwrap();
        fs::create_dir(&victim).unwrap();
        fs::write(victim.join("decoy"), b"x").unwrap();

        let err = target.move_into(&trash, OsStr::new("t1")).unwrap_err();
        assert!(is_replaced(&err), "{err}");
        assert!(victim.join("decoy").exists());
        assert!(root.join("moved/f").exists());
        assert_eq!(fs::read_dir(&trash).unwrap().count(), 0);
    }

    #[test]
    fn move_into_moves_the_checked_directory() {
        let (_d, root, victim) = world();
        let trash = root.join("trash");
        fs::create_dir(&trash).unwrap();
        Target::open(&victim, &id(&victim))
            .unwrap()
            .move_into(&trash, OsStr::new("t1"))
            .unwrap();
        assert!(trash.join("t1/f").exists() && !victim.exists());
        // An occupied destination name is never overwritten.
        fs::create_dir(&victim).unwrap();
        let again = Target::open(&victim, &id(&victim)).unwrap();
        assert!(again.move_into(&trash, OsStr::new("t1")).is_err());
        assert!(trash.join("t1/f").exists() && victim.exists());
    }

    #[test]
    fn rename_noreplace_never_overwrites() {
        let (_d, root, victim) = world();
        let empty_dir = root.join("empty");
        fs::create_dir(&empty_dir).unwrap();
        let file = root.join("file");
        fs::write(&file, b"keep").unwrap();
        for occupied in [&empty_dir, &file] {
            let err = rename_noreplace(&victim, occupied).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists, "{err}");
        }
        assert!(victim.join("f").exists() && empty_dir.is_dir());
        assert_eq!(fs::read(&file).unwrap(), b"keep");
        rename_noreplace(&victim, &root.join("free")).unwrap();
        assert!(root.join("free/f").exists());
    }

    #[test]
    fn only_identity_errors_count_as_replaced() {
        assert!(is_replaced(&replaced()));
        assert!(!is_replaced(&io::Error::other("other")));
        assert!(!is_replaced(&io::Error::from(io::ErrorKind::NotFound)));
    }
}
