//! The two ways an item leaves the disk: deletion and the system trash.

use std::io;
use std::path::{Path, PathBuf};

use crate::fsat::{self, Target};
use crate::scan::Identity;

/// Performs removals. Abstracted so tests never touch the real trash.
///
/// `expected` is the identity raccoon just checked. The directory is
/// opened without following symlinks and compared with it before anything
/// is removed; a mismatch is an [`fsat::Replaced`] error.
pub trait Remover: Sync {
    /// Permanently deletes a directory tree without following symlinks.
    fn delete(&self, path: &Path, expected: &Identity) -> io::Result<()>;
    /// Moves `path` to the trash; returns where it went when the platform
    /// reports it.
    fn trash(&self, path: &Path, expected: &Identity) -> io::Result<Option<PathBuf>>;
    /// Moves a trashed item back to `original`.
    fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()>;
}

/// Permanently deletes the directory tree at `path` if it is `expected`,
/// working through directory file descriptors only.
pub fn delete_tree(path: &Path, expected: &Identity) -> io::Result<()> {
    Target::open(path, expected)?.delete()
}

/// The system trash of the user whose home is `home`.
#[derive(Debug, Clone)]
pub struct SystemRemover {
    home: PathBuf,
}

impl SystemRemover {
    pub fn new(home: &Path) -> Self {
        Self {
            home: home.to_path_buf(),
        }
    }
}

impl Remover for SystemRemover {
    fn delete(&self, path: &Path, expected: &Identity) -> io::Result<()> {
        delete_tree(path, expected)
    }

    /// The system trash APIs take a path, so the check happens right
    /// before the call (and, where the trash location is known, after it).
    fn trash(&self, path: &Path, expected: &Identity) -> io::Result<Option<PathBuf>> {
        let target = Target::open(path, expected)?;
        if !target.is_at(path) {
            return Err(fsat::replaced());
        }
        platform::trash(path, &target)
    }

    fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()> {
        platform::untrash(&self.home, trashed, original)
    }
}

/// Resolves the directory a trashed item sits in. Journal entries are
/// untrusted, so `..`/`.` components and symlinked items are refused and
/// the parent is canonicalized before it is compared with a trash location.
fn trash_parent(trashed: &Path) -> io::Result<PathBuf> {
    let invalid = |why: &str| io::Error::new(io::ErrorKind::InvalidInput, why.to_owned());
    if !trashed.is_absolute()
        || trashed.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(invalid("trash path is not normalized"));
    }
    if std::fs::symlink_metadata(trashed)?.file_type().is_symlink() {
        return Err(invalid("trashed item is a symlink"));
    }
    trashed
        .parent()
        .ok_or_else(|| invalid("trash path has no parent"))?
        .canonicalize()
}

/// Moves items into a directory owned by raccoon instead of the system
/// trash. Used when `RACCOON_HOME` isolates raccoon from the real home.
#[derive(Debug, Clone)]
pub struct PrivateTrash {
    dir: PathBuf,
}

impl PrivateTrash {
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_path_buf(),
        }
    }
}

impl Remover for PrivateTrash {
    fn delete(&self, path: &Path, expected: &Identity) -> io::Result<()> {
        delete_tree(path, expected)
    }

    fn trash(&self, path: &Path, expected: &Identity) -> io::Result<Option<PathBuf>> {
        crate::util::create_private_dir(&self.dir)?;
        let target = Target::open(path, expected)?;
        let name = path
            .file_name()
            .map_or_else(Default::default, |n| n.to_string_lossy().into_owned());
        let dest_name = format!("{}-{name}", crate::util::unique_suffix());
        target.move_into(&self.dir, dest_name.as_ref())?;
        Ok(Some(self.dir.join(dest_name)))
    }

    fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()> {
        if Some(trash_parent(trashed)?) != self.dir.canonicalize().ok() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not in raccoon's trash",
            ));
        }
        rename_back(trashed, original)
    }
}

/// Moves a trashed item back; the rename itself refuses to overwrite, so
/// nothing created at `original` meanwhile can be replaced.
fn rename_back(trashed: &Path, original: &Path) -> io::Result<()> {
    fsat::rename_noreplace(trashed, original)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::io;
    use std::path::{Path, PathBuf};

    use objc2::rc::Retained;
    use objc2_foundation::{NSFileManager, NSString, NSURL};

    use crate::fsat::{self, Target};

    /// Trashes `path`. If the item that landed in the trash is not
    /// `target` (it was swapped after the check), it is put back.
    pub fn trash(path: &Path, target: &Target) -> io::Result<Option<PathBuf>> {
        let path_str = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
        })?;
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let manager = NSFileManager::defaultManager();
        let mut resulting: Option<Retained<NSURL>> = None;
        manager
            .trashItemAtURL_resultingItemURL_error(&url, Some(&mut resulting))
            .map_err(|e| io::Error::other(e.localizedDescription().to_string()))?;
        let trashed = resulting
            .and_then(|u| u.path())
            .map(|p| PathBuf::from(p.to_string()));
        if let Some(trashed) = &trashed
            && !target.is_at(trashed)
        {
            fsat::rename_noreplace(trashed, path)?;
            return Err(fsat::replaced());
        }
        Ok(trashed)
    }

    /// Restores only items sitting directly in `~/.Trash` or in a volume's
    /// `/Volumes/<name>/.Trashes/<uid>`.
    pub fn untrash(home: &Path, trashed: &Path, original: &Path) -> io::Result<()> {
        let parent = super::trash_parent(trashed)?;
        let home_trash = home.join(".Trash").canonicalize().ok();
        let volume_trash = parent
            .parent()
            .filter(|p| p.file_name().is_some_and(|n| n == ".Trashes"))
            .and_then(Path::parent)
            .and_then(Path::parent)
            .is_some_and(|p| p == Path::new("/Volumes"));
        if Some(&parent) != home_trash.as_ref() && !volume_trash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not a trash location",
            ));
        }
        super::rename_back(trashed, original)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::io;
    use std::path::{Path, PathBuf};

    use trash::os_limited;

    /// The freedesktop trash is path-based and does not report where the
    /// item went, so only the check right before the call applies.
    pub fn trash(path: &Path, _target: &crate::fsat::Target) -> io::Result<Option<PathBuf>> {
        trash::delete(path).map_err(|e| io::Error::other(e.to_string()))?;
        // The freedesktop trash stores files under files/<name>; find the
        // entry we just created by original location, newest first.
        let items = os_limited::list().map_err(|e| io::Error::other(e.to_string()))?;
        let found = items
            .into_iter()
            .filter(|i| i.original_path() == path)
            .max_by_key(|i| i.time_deleted);
        Ok(found.map(|i| PathBuf::from(i.id)))
    }

    /// The freedesktop trash is looked up by entry id, so only real trash
    /// entries can be restored; `home` is not needed.
    ///
    /// The trash crate reserves `original` (`create_dir` / `create_new`) and
    /// then renames over its own placeholder; that refuses an occupied path
    /// but is not the atomic no-replace rename used elsewhere.
    pub fn untrash(_home: &Path, trashed: &Path, original: &Path) -> io::Result<()> {
        if std::fs::symlink_metadata(original).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "original path is occupied",
            ));
        }
        let items = os_limited::list().map_err(|e| io::Error::other(e.to_string()))?;
        let item = items
            .into_iter()
            .find(|i| Path::new(&i.id) == trashed)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "item is no longer in the trash")
            })?;
        os_limited::restore_all([item]).map_err(|e| io::Error::other(e.to_string()))
    }
}

#[cfg(test)]
pub mod testing {
    //! A remover that records calls and simulates the trash in a directory.

    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    use crate::scan::Identity;

    #[derive(Debug)]
    pub struct FakeRemover {
        pub trash_dir: PathBuf,
        pub fail: Mutex<Option<io::ErrorKind>>,
        /// Runs with the item's path right before it is removed: simulates
        /// another process changing the disk after raccoon's checks.
        pub before: Mutex<Option<fn(&Path)>>,
    }

    impl FakeRemover {
        pub fn new(trash_dir: &Path) -> Self {
            std::fs::create_dir_all(trash_dir).unwrap();
            Self {
                trash_dir: trash_dir.to_path_buf(),
                fail: Mutex::new(None),
                before: Mutex::new(None),
            }
        }

        /// Runs the `before` hook, then the injected failure if any.
        fn before_removal(&self, path: &Path) -> io::Result<()> {
            if let Some(hook) = *self.before.lock().unwrap() {
                hook(path);
            }
            match *self.fail.lock().unwrap() {
                Some(kind) => Err(io::Error::new(kind, "injected failure")),
                None => Ok(()),
            }
        }
    }

    impl super::Remover for FakeRemover {
        fn delete(&self, path: &Path, expected: &Identity) -> io::Result<()> {
            self.before_removal(path)?;
            super::delete_tree(path, expected)
        }

        fn trash(&self, path: &Path, expected: &Identity) -> io::Result<Option<PathBuf>> {
            self.before_removal(path)?;
            let target = crate::fsat::Target::open(path, expected)?;
            let n = std::fs::read_dir(&self.trash_dir)?.count().to_string();
            target.move_into(&self.trash_dir, n.as_ref())?;
            Ok(Some(self.trash_dir.join(n)))
        }

        fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()> {
            crate::fsat::rename_noreplace(trashed, original)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn delete_does_not_follow_symlinks() {
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("keep"), b"x").unwrap();
        let dir = tempfile::tempdir().unwrap();
        let victim = dir.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        symlink(outside.path(), victim.join("link")).unwrap();
        delete_tree(&victim, &Identity::of(&victim).unwrap()).unwrap();
        assert!(!victim.exists());
        assert!(outside.path().join("keep").exists());
    }

    /// Uses the real system trash; run with `cargo test -- --ignored`.
    #[test]
    #[ignore = "touches the real user trash"]
    fn real_trash_round_trip() {
        let dir = tempfile::tempdir_in(std::env::var("HOME").unwrap()).unwrap();
        let victim = dir.path().join("raccoon-trash-test");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("f"), b"x").unwrap();
        let remover = SystemRemover::new(Path::new(&std::env::var("HOME").unwrap()));
        let trashed = remover
            .trash(&victim, &Identity::of(&victim).unwrap())
            .unwrap()
            .expect("trash location");
        assert!(!victim.exists());
        remover.untrash(&trashed, &victim).unwrap();
        assert!(victim.join("f").exists());
    }

    #[test]
    fn private_trash_refuses_paths_outside_it() {
        let dir = tempfile::tempdir().unwrap();
        let trash = PrivateTrash::new(&dir.path().join("trash"));
        let item = dir.path().join("item");
        std::fs::create_dir(&item).unwrap();
        let trashed = trash
            .trash(&item, &Identity::of(&item).unwrap())
            .unwrap()
            .unwrap();

        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"x").unwrap();
        let escape = dir.path().join("trash/../secret");
        let moved = dir.path().join("moved");
        assert!(trash.untrash(&escape, &moved).is_err());
        assert!(trash.untrash(&secret, &moved).is_err());
        assert!(secret.exists() && !moved.exists());

        trash.untrash(&trashed, &item).unwrap();
        assert!(item.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_restore_refuses_non_trash_paths() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(home.join("x/.Trash")).unwrap();
        let secret = home.join("secret");
        std::fs::write(&secret, b"x").unwrap();
        let remover = SystemRemover::new(&home);
        let moved = home.join("moved");
        for trashed in [
            home.join("x/.Trash/../../secret"),
            secret.clone(),
            home.join("x/.Trash"),
        ] {
            assert!(
                remover.untrash(&trashed, &moved).is_err(),
                "{}",
                trashed.display()
            );
        }
        assert!(secret.exists() && !moved.exists());
    }
}
