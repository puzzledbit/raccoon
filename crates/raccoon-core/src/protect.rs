//! Deterministic protections. Nothing (config, AI, agent) can override these.

use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::env::Env;
use crate::rules::Rule;

/// Why a path must not be removed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum Refusal {
    #[error("path is not absolute or not normalized")]
    NotNormalized,
    #[error("path is the home directory or one of its ancestors")]
    HomeOrAncestor,
    #[error("path is inside a system location ({root})")]
    SystemLocation { root: String },
    #[error("path is inside a protected location ({location})")]
    ProtectedLocation { location: String },
    #[error("only build artifacts may be removed from {location}")]
    UserDataLocation { location: String },
    #[error("path is outside the home directory and is not a build artifact")]
    OutsideHome,
    #[error("path is a symlink or goes through one")]
    Symlink,
    #[error("path no longer exists")]
    Missing,
}

/// System roots that raccoon never touches.
const SYSTEM_ROOTS: &[&str] = &[
    "/System",
    "/usr",
    "/bin",
    "/sbin",
    "/etc",
    "/private",
    "/Library",
    "/Applications",
    "/var",
    "/opt",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/lib",
    "/lib64",
    "/lib32",
    "/snap",
    "/root",
    "/run",
    "/tmp",
    "/cores",
    "/nix",
];

/// Whether `home` is unusable as a home directory: `/`, a system root, or
/// the superuser's home.
pub fn is_system_home(home: &Path) -> bool {
    SYSTEM_ROOTS
        .iter()
        // Also the directories that hold every user's home: a home there
        // would put other users' files "inside home".
        .chain(&[
            "/",
            "/var/root",
            "/Users",
            "/home",
            "/System/Volumes/Data",
            "/System/Volumes/Data/Users",
        ])
        .any(|r| home == Path::new(r) || Path::new(r).canonicalize().is_ok_and(|c| c == home))
}

/// Home-relative locations whose whole subtree is off limits: synced cloud
/// storage, credentials, mail and message stores, and the trash itself.
const PROTECTED_SUBTREES: &[&str] = &[
    "Library/Mobile Documents",
    "Library/CloudStorage",
    "Library/Keychains",
    "Library/Mail",
    "Library/Messages",
    "Library/Containers/com.apple.mail",
    "Library/Group Containers",
    "Library/Application Support/MobileSync",
    ".Trash",
    ".local/share/Trash",
    ".local/share/keyrings",
    ".ssh",
    ".gnupg",
    ".aws",
    ".azure",
    ".kube",
    ".docker",
    ".password-store",
    ".config/gh",
    ".config/gcloud",
    ".config/op",
    ".config/raccoon",
    ".local/state/raccoon",
];

/// Home-relative folders that hold personal files. The folder itself is
/// protected; inside it only rule-matched build artifacts may be removed.
const USER_DATA_ROOTS: &[&str] = &[
    "Documents",
    "Desktop",
    "Downloads",
    "Pictures",
    "Movies",
    "Music",
    "Public",
    "Videos",
];

/// Extensions of macOS package directories that are user libraries.
const PROTECTED_PACKAGES: &[&str] = &["photoslibrary", "musiclibrary", "tvlibrary", "photolibrary"];

/// Checks a candidate path against all static protections.
///
/// `artifact` says whether the path was matched by a project-artifact rule;
/// such paths may live in user-data folders and outside the home directory.
/// The check also refuses symlinks anywhere along the path.
pub fn check(env: &Env, path: &Path, artifact: bool) -> Result<(), Refusal> {
    check_static(env, path, artifact)?;
    check_no_symlinks(path)
}

/// The path-only part of [`check`]: no filesystem access.
pub fn check_static(env: &Env, path: &Path, artifact: bool) -> Result<(), Refusal> {
    check_static_inner(env, path, artifact, false)
}

pub fn check_rule(env: &Env, path: &Path, rule: &Rule) -> Result<(), Refusal> {
    check_rule_static(env, path, rule)?;
    check_no_symlinks(path)
}

pub fn check_rule_static(env: &Env, path: &Path, rule: &Rule) -> Result<(), Refusal> {
    if rule.is_inventory() || rule.category.is_managed() {
        return Err(Refusal::ProtectedLocation {
            location: crate::inventory::guidance(rule.category).to_owned(),
        });
    }
    if rule.is_personal_file() {
        check_personal_static(env, path)
    } else {
        check_static(env, path, rule.is_project_artifact())
    }
}

pub fn check_personal_static(env: &Env, path: &Path) -> Result<(), Refusal> {
    check_static_inner(env, path, false, true)?;
    if !crate::personal::in_scope(env, path) {
        return Err(Refusal::ProtectedLocation {
            location: "application data or hidden files".to_owned(),
        });
    }
    Ok(())
}

/// Entering a personal folder is allowed; removing that folder is not.
pub(crate) fn check_walk(env: &Env, path: &Path) -> Result<(), Refusal> {
    if path == env.home || USER_DATA_ROOTS.iter().any(|p| path == env.home.join(p)) {
        Ok(())
    } else {
        check_static(env, path, true)
    }
}

fn check_static_inner(
    env: &Env,
    path: &Path,
    artifact: bool,
    personal: bool,
) -> Result<(), Refusal> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(Refusal::NotNormalized);
    }
    if env.home.starts_with(path) {
        return Err(Refusal::HomeOrAncestor);
    }

    let has_protected_package = path.components().any(|c| {
        Path::new(c.as_os_str())
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| PROTECTED_PACKAGES.contains(&e.to_ascii_lowercase().as_str()))
    });
    if has_protected_package {
        return Err(Refusal::ProtectedLocation {
            location: "media library".to_owned(),
        });
    }

    let Ok(rel) = path.strip_prefix(&env.home) else {
        if let Some(root) = SYSTEM_ROOTS.iter().find(|r| path.starts_with(r)) {
            return Err(Refusal::SystemLocation {
                root: (*root).to_owned(),
            });
        }
        return if artifact {
            Ok(())
        } else {
            Err(Refusal::OutsideHome)
        };
    };

    if let Some(loc) = PROTECTED_SUBTREES.iter().find(|p| rel.starts_with(p)) {
        return Err(Refusal::ProtectedLocation {
            location: format!("~/{loc}"),
        });
    }
    if let Some(loc) = USER_DATA_ROOTS.iter().find(|p| rel.starts_with(p))
        && (rel == Path::new(loc) || !(artifact || personal))
    {
        return Err(Refusal::UserDataLocation {
            location: format!("~/{loc}"),
        });
    }
    Ok(())
}

/// Refuses when `path` or any ancestor is a symlink, or when it is missing.
fn check_no_symlinks(path: &Path) -> Result<(), Refusal> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(Refusal::Symlink),
        Ok(_) => {}
        Err(_) => return Err(Refusal::Missing),
    }
    match fs::canonicalize(path) {
        Ok(real) if real == path => Ok(()),
        Ok(_) => Err(Refusal::Symlink),
        Err(_) => Err(Refusal::Missing),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn env() -> (tempfile::TempDir, Env) {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        (dir, env)
    }

    #[test]
    fn refuses_home_root_and_ancestors() {
        let (_d, env) = env();
        assert_eq!(
            check_static(&env, &env.home, true),
            Err(Refusal::HomeOrAncestor)
        );
        assert_eq!(
            check_static(&env, Path::new("/"), true),
            Err(Refusal::HomeOrAncestor)
        );
        let parent = env.home.parent().unwrap();
        assert_eq!(
            check_static(&env, parent, true),
            Err(Refusal::HomeOrAncestor)
        );
    }

    #[test]
    fn refuses_relative_and_dotted_paths() {
        let (_d, env) = env();
        assert_eq!(
            check_static(&env, Path::new("rel/x"), true),
            Err(Refusal::NotNormalized)
        );
        let dotted = env.home.join("a/../b");
        assert_eq!(
            check_static(&env, &dotted, true),
            Err(Refusal::NotNormalized)
        );
    }

    #[test]
    fn refuses_system_locations_even_for_artifacts() {
        let (_d, env) = env();
        for p in [
            "/usr/local/lib/node_modules",
            "/System/Library/Caches",
            "/etc/x",
        ] {
            assert!(
                matches!(
                    check_static(&env, Path::new(p), true),
                    Err(Refusal::SystemLocation { .. })
                ),
                "{p}"
            );
        }
    }

    #[test]
    fn outside_home_only_artifacts_allowed() {
        let (_d, env) = env();
        let p = Path::new("/Volumes/Work/app/node_modules");
        assert_eq!(check_static(&env, p, true), Ok(()));
        assert_eq!(check_static(&env, p, false), Err(Refusal::OutsideHome));
    }

    #[test]
    fn refuses_protected_subtrees() {
        let (_d, env) = env();
        for rel in [
            ".ssh",
            ".ssh/keys",
            "Library/Mobile Documents/x",
            "Library/Keychains",
            ".Trash/old",
        ] {
            assert!(
                matches!(
                    check_static(&env, &env.home.join(rel), true),
                    Err(Refusal::ProtectedLocation { .. })
                ),
                "{rel}"
            );
        }
    }

    #[test]
    fn refuses_media_libraries_anywhere() {
        let (_d, env) = env();
        let p = env
            .home
            .join("Pictures/Photos Library.photoslibrary/resources");
        assert!(matches!(
            check_static(&env, &p, true),
            Err(Refusal::ProtectedLocation { .. })
        ));
    }

    #[test]
    fn user_data_roots_allow_only_artifacts_inside() {
        let (_d, env) = env();
        let docs = env.home.join("Documents");
        assert!(matches!(
            check_static(&env, &docs, true),
            Err(Refusal::UserDataLocation { .. })
        ));
        let artifact = docs.join("app/node_modules");
        assert_eq!(check_static(&env, &artifact, true), Ok(()));
        assert!(matches!(
            check_static(&env, &docs.join("taxes"), false),
            Err(Refusal::UserDataLocation { .. })
        ));
    }

    #[test]
    fn refuses_symlinks_and_paths_through_symlinks() {
        let (_d, env) = env();
        let real = env.home.join("real");
        fs::create_dir_all(real.join("target")).unwrap();
        symlink(&real, env.home.join("link")).unwrap();
        assert_eq!(
            check(&env, &env.home.join("link"), true),
            Err(Refusal::Symlink)
        );
        assert_eq!(
            check(&env, &env.home.join("link/target"), true),
            Err(Refusal::Symlink)
        );
        assert_eq!(check(&env, &real.join("target"), true), Ok(()));
    }

    #[test]
    fn refuses_missing_paths() {
        let (_d, env) = env();
        assert_eq!(
            check(&env, &env.home.join("gone"), true),
            Err(Refusal::Missing)
        );
    }
}
