//! Process environment: home directory, config/state locations and platform.

use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Environment variable that overrides the home directory raccoon works on.
/// Used by tests and for scanning another user's tree without touching `$HOME`.
pub const HOME_OVERRIDE_VAR: &str = "RACCOON_HOME";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Macos,
    Linux,
}

impl Platform {
    pub const fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }
}

#[derive(Debug, Clone)]
pub struct Env {
    /// Canonical home directory.
    pub home: PathBuf,
    /// Device of the home directory; items elsewhere are treated as external.
    pub home_dev: u64,
    /// True when `RACCOON_HOME` is set. Removals then go to a private trash
    /// under the state directory instead of the system trash, so an
    /// overridden home never touches the user's real trash.
    pub isolated: bool,
    pub config_dir: PathBuf,
    pub state_dir: PathBuf,
    pub platform: Platform,
}

#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    #[error("cannot determine home directory: set HOME or {HOME_OVERRIDE_VAR}")]
    NoHome,
    #[error("home directory {path} is not accessible: {source}")]
    BadHome {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("refusing to run with home directory {0}: it is a system location")]
    SystemHome(PathBuf),
    #[error("refusing to run as root: raccoon cleans one user's files and never needs privileges")]
    Root,
}

impl Env {
    /// Builds the environment from process variables.
    ///
    /// `RACCOON_HOME` wins over `HOME` and also disables `XDG_*` lookups so an
    /// overridden home is fully isolated.
    pub fn from_process() -> Result<Self, EnvError> {
        if running_as_root() {
            return Err(EnvError::Root);
        }
        if let Some(home) = std::env::var_os(HOME_OVERRIDE_VAR) {
            let mut env = Self::with_home(Path::new(&home))?;
            env.isolated = true;
            return Ok(env);
        }
        let home = std::env::var_os("HOME").ok_or(EnvError::NoHome)?;
        let mut env = Self::with_home(Path::new(&home))?;
        if let Some(dir) = xdg_dir("XDG_CONFIG_HOME") {
            env.config_dir = dir.join("raccoon");
        }
        if let Some(dir) = xdg_dir("XDG_STATE_HOME") {
            env.state_dir = dir.join("raccoon");
        }
        Ok(env)
    }

    /// Builds an environment rooted at `home`, with XDG-style default locations
    /// beneath it on every platform.
    pub fn with_home(home: &Path) -> Result<Self, EnvError> {
        let bad = |source| EnvError::BadHome {
            path: home.to_path_buf(),
            source,
        };
        let home = home.canonicalize().map_err(bad)?;
        // Protections are expressed relative to home; a home of `/` or a
        // system directory (e.g. root's home) would disable them.
        if crate::protect::is_system_home(&home) {
            return Err(EnvError::SystemHome(home));
        }
        let home_dev = std::fs::metadata(&home).map_err(bad)?.dev();
        Ok(Self {
            config_dir: home.join(".config/raccoon"),
            state_dir: home.join(".local/state/raccoon"),
            home,
            home_dev,
            isolated: false,
            platform: Platform::current(),
        })
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn decisions_file(&self) -> PathBuf {
        self.config_dir.join("decisions.toml")
    }

    pub fn journal_file(&self) -> PathBuf {
        self.state_dir.join("journal.jsonl")
    }

    pub fn pending_file(&self) -> PathBuf {
        self.state_dir.join("pending.json")
    }

    pub fn plans_dir(&self) -> PathBuf {
        self.state_dir.join("plans")
    }

    /// Private trash used in isolated mode.
    pub fn private_trash_dir(&self) -> PathBuf {
        self.state_dir.join("trash")
    }

    /// Expands a leading `~` or `~/` against the home directory.
    pub fn expand(&self, raw: &str) -> PathBuf {
        if raw == "~" {
            self.home.clone()
        } else if let Some(rest) = raw.strip_prefix("~/") {
            self.home.join(rest)
        } else {
            PathBuf::from(raw)
        }
    }

    /// A path given by a user or agent: absolute or `~/…`, made canonical.
    /// Relative paths are refused because they would depend on the
    /// directory the program was started in.
    pub fn resolve(&self, raw: &str) -> Result<PathBuf, ResolveError> {
        let path = self.expand(raw);
        if !path.is_absolute() {
            return Err(ResolveError::Relative(raw.to_owned()));
        }
        path.canonicalize().map_err(|source| ResolveError::Missing {
            path: raw.to_owned(),
            source,
        })
    }

    /// Renders `path` relative to home as `~/...` when possible.
    pub fn display(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        }
    }
}

#[allow(unsafe_code)]
fn running_as_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

fn xdg_dir(var: &str) -> Option<PathBuf> {
    let value = std::env::var_os(var)?;
    let path = PathBuf::from(value);
    // The XDG spec says relative paths are invalid and must be ignored.
    path.is_absolute().then_some(path)
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("{0:?} is relative; use an absolute path or ~/…")]
    Relative(String),
    #[error("{path}: {source}")]
    Missing { path: String, source: io::Error },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_and_display_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        let p = env.expand("~/a/b");
        assert_eq!(p, env.home.join("a/b"));
        assert_eq!(env.display(&p), "~/a/b");
        assert_eq!(env.display(&env.home), "~");
        assert_eq!(env.expand("/abs"), PathBuf::from("/abs"));
    }

    #[test]
    fn refuses_system_homes() {
        // Only the ones that exist here: /Users is macOS, /home is Linux.
        for home in ["/", "/etc", "/usr", "/Users", "/home"]
            .into_iter()
            .filter(|h| Path::new(h).exists())
        {
            assert!(
                matches!(
                    Env::with_home(Path::new(home)),
                    Err(EnvError::SystemHome(_))
                ),
                "{home}"
            );
        }
    }

    #[test]
    fn home_is_canonicalized() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        assert_eq!(env.home, dir.path().canonicalize().unwrap());
    }
}
