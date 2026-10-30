//! Asking git whether a build artifact directory contains tracked files.

use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::process;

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
    cmd.arg("-C")
        .arg(parent)
        .args([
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
            if stderr.contains("not a git repository") {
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
