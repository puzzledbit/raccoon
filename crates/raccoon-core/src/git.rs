//! Asking git whether a build artifact directory contains tracked files.

use std::ffi::OsStr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use rustix::fs::{AtFlags, FileType, Stat, fstat, statat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::{fsat, process};

const GIT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum GitStatus {
    /// Not inside a repository, or nothing under the directory is tracked.
    Untracked,
    /// At least one file under the directory is tracked by git.
    Tracked,
    /// git could not answer; callers must treat this conservatively.
    Unknown { reason: String },
}

/// Checks whether anything inside `dir` is tracked by git.
///
/// Repository configuration is untrusted (the scanned tree may come from
/// anywhere), so options that make git execute configured programs are
/// disabled.
pub fn tracked_status(dir: &Path) -> GitStatus {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return GitStatus::Unknown {
            reason: "path has no parent".to_owned(),
        };
    };
    if !may_be_in_repository(parent) {
        return GitStatus::Untracked;
    }
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(parent);
    query(cmd, name, true)
}

/// Finds the project from the opened parent and runs Git inside the opened
/// repository metadata directory, with a repository-relative pathspec.
pub(crate) fn tracked_status_open(parent: BorrowedFd<'_>, path: &Path) -> GitStatus {
    let result: std::io::Result<GitStatus> = (|| {
        let Some((metadata, relative)) = open_project_index(parent, path)? else {
            return Ok(GitStatus::Untracked);
        };
        let mut cmd = command_in(metadata)?;
        cmd.args(["--git-dir=.", "--work-tree=."]);
        Ok(query(cmd, relative.as_os_str(), false))
    })();
    match result {
        Ok(status) => status,
        Err(e) => GitStatus::Unknown {
            reason: e.to_string(),
        },
    }
}

/// Walks toward the root from the opened parent. Each step checks the
/// original child name in the new ancestor before trusting its repository.
fn open_project_index(
    parent: BorrowedFd<'_>,
    path: &Path,
) -> std::io::Result<Option<(OwnedFd, PathBuf)>> {
    let uncertain = || std::io::Error::other("could not validate the Git repository context");
    let unsupported = || std::io::Error::other("Git repository metadata uses an indirect layout");
    let mut directory = path.parent().ok_or_else(uncertain)?;
    let mut relative = PathBuf::from(path.file_name().ok_or_else(uncertain)?);
    let mut current = parent.try_clone_to_owned()?;
    let mut identity = fsat::key(&fstat(&current)?);
    for _ in 0..fsat::MAX_DEPTH {
        if let Some(stat) = lookup(&current, ".git")? {
            if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
                return Err(unsupported());
            }
            let metadata = fsat::open_child(&current, ".git")?;
            if fsat::key(&stat) != fsat::key(&fstat(&metadata)?) {
                return Err(uncertain());
            }
            if lookup(&metadata, "commondir")?.is_some()
                || lookup(&metadata, "index")?.is_some_and(|stat| {
                    FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile
                })
            {
                return Err(unsupported());
            }
            return Ok(Some((metadata, relative)));
        }
        if lookup(&current, "HEAD")?.is_some() && lookup(&current, "objects")?.is_some() {
            return Err(unsupported());
        }
        let above = fsat::open_child(current.as_fd(), "..")?;
        let above_identity = fsat::key(&fstat(&above)?);
        let Some(name) = directory.file_name() else {
            return if identity == above_identity {
                Ok(None)
            } else {
                Err(uncertain())
            };
        };
        let child = statat(&above, name, AtFlags::SYMLINK_NOFOLLOW)?;
        if identity != fsat::key(&child) || identity == above_identity {
            return Err(uncertain());
        }
        relative = Path::new(name).join(relative);
        directory = directory.parent().ok_or_else(uncertain)?;
        current = above;
        identity = above_identity;
    }
    Err(uncertain())
}

fn lookup(directory: &OwnedFd, name: &str) -> rustix::io::Result<Option<Stat>> {
    match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => Ok(Some(stat)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

#[allow(unsafe_code)]
fn command_in(directory: OwnedFd) -> std::io::Result<Command> {
    let mut cmd = Command::new("git");
    // Preserve the meaning of relative PATH entries across the child chdir.
    if let Some(path) = std::env::var_os("PATH") {
        let cwd = std::env::current_dir()?;
        let paths = std::env::split_paths(&path).map(|entry| cwd.join(entry));
        let path = std::env::join_paths(paths).map_err(std::io::Error::other)?;
        cmd.env("PATH", path);
    }
    // SAFETY: The closure owns the descriptor and runs only the
    // async-signal-safe fchdir syscall before exec. CLOEXEC closes the
    // descriptor at exec; the parent process's cwd never changes.
    unsafe {
        cmd.pre_exec(move || {
            if libc::fchdir(directory.as_raw_fd()) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    Ok(cmd)
}

fn query(mut cmd: Command, name: &OsStr, allow_missing_repository: bool) -> GitStatus {
    cmd.args([
        "--literal-pathspecs",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.untrackedCache=false",
    ])
    .args(["ls-files", "-z", "--"])
    .arg(name)
    // Error messages are matched below; keep them untranslated.
    .env("LC_ALL", "C")
    .env("GIT_OPTIONAL_LOCKS", "0")
    .env("GIT_TERMINAL_PROMPT", "0")
    .env_remove("GIT_DIR")
    .env_remove("GIT_WORK_TREE")
    .env_remove("GIT_INDEX_FILE");
    // Keep the existing process controls for both scan and apply queries.
    match process::run(cmd, None, GIT_TIMEOUT) {
        Ok(out) if out.status.success() => {
            if out.stdout.is_empty() {
                GitStatus::Untracked
            } else {
                GitStatus::Tracked
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if allow_missing_repository && stderr.contains("not a git repository") {
                GitStatus::Untracked
            } else {
                GitStatus::Unknown {
                    reason: stderr
                        .lines()
                        .next()
                        .unwrap_or("git failed")
                        .trim()
                        .to_owned(),
                }
            }
        }
        Err(e) => GitStatus::Unknown {
            reason: e.to_string(),
        },
    }
}

/// git finds a repository through a `.git` entry in a directory or one of
/// its ancestors, or by a directory being a git directory itself (`HEAD`,
/// `objects/`, `refs/`, possibly with a work tree configured). `GIT_DIR` is
/// removed above. When neither can apply, starting git would only answer
/// "not a git repository", which costs a process per item. Any lookup error
/// other than "not found" counts as a maybe, so git still decides.
fn may_be_in_repository(dir: &Path) -> bool {
    let exists = |path: &Path| match std::fs::symlink_metadata(path) {
        Ok(_) => true,
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    };
    dir.ancestors()
        .any(|a| exists(&a.join(".git")) || exists(&a.join("HEAD")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn git(dir: &Path, args: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(status.status.success(), "{status:?}");
    }

    #[test]
    fn only_a_git_entry_above_makes_git_worth_asking() {
        let dir = tempfile::tempdir().unwrap();
        let deep = dir.path().join("a/b");
        fs::create_dir_all(&deep).unwrap();
        // The temp dir may itself sit inside a repository (e.g. a checkout
        // used as TMPDIR); only assert the negative case when it does not.
        if !dir.path().ancestors().any(|a| a.join(".git").exists()) {
            assert!(!may_be_in_repository(&deep));
        }
        fs::write(dir.path().join("a/.git"), b"gitdir: elsewhere").unwrap();
        assert!(may_be_in_repository(&deep), "a gitfile counts");
    }

    #[test]
    fn a_directory_that_is_a_git_dir_with_a_work_tree_is_asked() {
        // git also finds a repository when a directory is itself a git
        // directory; with `core.bare = false` its files can be tracked
        // without any `.git` entry around.
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        git(dir.path(), &["init", "-q", "--bare", "repo"]);
        git(&repo, &["config", "core.bare", "false"]);
        git(&repo, &["config", "core.worktree", "."]);
        fs::create_dir(repo.join("build")).unwrap();
        fs::write(repo.join("build/tracked.txt"), b"x").unwrap();
        git(&repo, &["add", "build/tracked.txt"]);
        assert!(!repo.join(".git").exists());
        assert_eq!(tracked_status(&repo.join("build")), GitStatus::Tracked);
    }

    #[test]
    fn outside_repository_is_untracked() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("target")).unwrap();
        assert_eq!(
            tracked_status(&dir.path().join("target")),
            GitStatus::Untracked
        );
    }

    #[test]
    fn index_query_from_open_parent_matches_path_query() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("repo");
        fs::create_dir(&repo).unwrap();
        git(&repo, &["init", "-q"]);
        fs::create_dir(repo.join("build")).unwrap();
        fs::write(repo.join("build/tracked"), b"x").unwrap();
        git(&repo, &["add", "build/tracked"]);
        let parent = fs::File::open(&repo).unwrap();
        let expected = tracked_status(&repo.join("build"));
        assert_eq!(expected, GitStatus::Tracked);
        fs::rename(&repo, dir.path().join("renamed")).unwrap();
        assert_eq!(
            tracked_status_open(parent.as_fd(), &repo.join("build")),
            expected
        );
    }

    #[test]
    fn opened_index_uses_a_repository_relative_path() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().canonicalize().unwrap();
        git(&repo, &["init", "-q"]);
        let parent = repo.join("packages/app");
        let build = parent.join("build");
        fs::create_dir_all(&build).unwrap();
        fs::write(build.join("tracked"), b"x").unwrap();
        git(&repo, &["add", "packages/app/build/tracked"]);
        let parent = fs::File::open(parent).unwrap();
        assert_eq!(
            tracked_status_open(parent.as_fd(), &build),
            GitStatus::Tracked
        );
    }

    #[test]
    fn indirect_git_metadata_cannot_supply_an_untracked_decision() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().canonicalize().unwrap();
        let build = repo.join("build");
        fs::create_dir(&build).unwrap();
        fs::write(repo.join(".git"), b"gitdir: elsewhere").unwrap();
        let parent = fs::File::open(&repo).unwrap();
        assert!(matches!(
            tracked_status_open(parent.as_fd(), &build),
            GitStatus::Unknown { .. }
        ));
    }

    #[test]
    fn detects_tracked_and_ignored_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path();
        git(repo, &["init", "-q"]);
        fs::create_dir(repo.join("build")).unwrap();
        fs::write(repo.join("build/committed.txt"), b"x").unwrap();
        fs::create_dir(repo.join("target")).unwrap();
        fs::write(repo.join("target/out.o"), b"x").unwrap();
        fs::write(repo.join(".gitignore"), b"target/\n").unwrap();
        git(repo, &["add", "build/committed.txt", ".gitignore"]);
        assert_eq!(tracked_status(&repo.join("build")), GitStatus::Tracked);
        assert_eq!(tracked_status(&repo.join("target")), GitStatus::Untracked);
    }
}
