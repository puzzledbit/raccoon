//! The two ways an item leaves the disk: deletion and the system trash.

use std::io;
use std::path::{Path, PathBuf};

/// Performs removals. Abstracted so tests never touch the real trash.
pub trait Remover: Sync {
    /// Permanently deletes a directory tree without following symlinks.
    fn delete(&self, path: &Path) -> io::Result<()>;
    /// Moves `path` to the trash; returns where it went when the platform
    /// reports it.
    fn trash(&self, path: &Path) -> io::Result<Option<PathBuf>>;
    /// Moves a trashed item back to `original`.
    fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemRemover;

impl Remover for SystemRemover {
    fn delete(&self, path: &Path) -> io::Result<()> {
        // std's remove_dir_all does not follow symlinks (CVE-2022-21658 fix).
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_dir() {
            std::fs::remove_dir_all(path)
        } else {
            std::fs::remove_file(path)
        }
    }

    fn trash(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        platform::trash(path)
    }

    fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()> {
        platform::untrash(trashed, original)
    }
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
    fn delete(&self, path: &Path) -> io::Result<()> {
        SystemRemover.delete(path)
    }

    fn trash(&self, path: &Path) -> io::Result<Option<PathBuf>> {
        crate::util::create_private_dir(&self.dir)?;
        let name = path
            .file_name()
            .map_or_else(Default::default, |n| n.to_string_lossy().into_owned());
        let dest = self
            .dir
            .join(format!("{}-{name}", crate::util::unique_suffix()));
        std::fs::rename(path, &dest)?;
        Ok(Some(dest))
    }

    fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()> {
        if !trashed.starts_with(&self.dir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "not in raccoon's trash",
            ));
        }
        rename_back(trashed, original)
    }
}

/// Moves a trashed item back, refusing to overwrite anything.
fn rename_back(trashed: &Path, original: &Path) -> io::Result<()> {
    if std::fs::symlink_metadata(original).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "original path is occupied",
        ));
    }
    std::fs::rename(trashed, original)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::io;
    use std::path::{Path, PathBuf};

    use objc2::rc::Retained;
    use objc2_foundation::{NSFileManager, NSString, NSURL};

    pub fn trash(path: &Path) -> io::Result<Option<PathBuf>> {
        let path_str = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
        })?;
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let manager = NSFileManager::defaultManager();
        let mut resulting: Option<Retained<NSURL>> = None;
        manager
            .trashItemAtURL_resultingItemURL_error(&url, Some(&mut resulting))
            .map_err(|e| io::Error::other(e.localizedDescription().to_string()))?;
        Ok(resulting
            .and_then(|u| u.path())
            .map(|p| PathBuf::from(p.to_string())))
    }

    pub fn untrash(trashed: &Path, original: &Path) -> io::Result<()> {
        // Journal entries are only trusted to point into a trash folder
        // (`~/.Trash` or a volume's `.Trashes`).
        let in_trash = trashed
            .components()
            .any(|c| c.as_os_str() == ".Trash" || c.as_os_str() == ".Trashes");
        if !in_trash {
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

    pub fn trash(path: &Path) -> io::Result<Option<PathBuf>> {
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

    pub fn untrash(trashed: &Path, original: &Path) -> io::Result<()> {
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

    #[derive(Debug)]
    pub struct FakeRemover {
        pub trash_dir: PathBuf,
        pub fail: Mutex<Option<io::ErrorKind>>,
    }

    impl FakeRemover {
        pub fn new(trash_dir: &Path) -> Self {
            std::fs::create_dir_all(trash_dir).unwrap();
            Self {
                trash_dir: trash_dir.to_path_buf(),
                fail: Mutex::new(None),
            }
        }

        fn check_fail(&self) -> io::Result<()> {
            match *self.fail.lock().unwrap() {
                Some(kind) => Err(io::Error::new(kind, "injected failure")),
                None => Ok(()),
            }
        }
    }

    impl super::Remover for FakeRemover {
        fn delete(&self, path: &Path) -> io::Result<()> {
            self.check_fail()?;
            super::SystemRemover.delete(path)
        }

        fn trash(&self, path: &Path) -> io::Result<Option<PathBuf>> {
            self.check_fail()?;
            let n = std::fs::read_dir(&self.trash_dir)?.count();
            let dest = self.trash_dir.join(format!("{n}"));
            std::fs::rename(path, &dest)?;
            Ok(Some(dest))
        }

        fn untrash(&self, trashed: &Path, original: &Path) -> io::Result<()> {
            if original.exists() {
                return Err(io::Error::new(io::ErrorKind::AlreadyExists, "occupied"));
            }
            std::fs::rename(trashed, original)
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
        SystemRemover.delete(&victim).unwrap();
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
        let trashed = SystemRemover
            .trash(&victim)
            .unwrap()
            .expect("trash location");
        assert!(!victim.exists());
        SystemRemover.untrash(&trashed, &victim).unwrap();
        assert!(victim.join("f").exists());
    }
}
