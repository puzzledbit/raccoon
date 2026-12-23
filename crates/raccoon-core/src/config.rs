//! User configuration (`config.toml`) and remembered per-directory decisions.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::env::Env;
use crate::rules::{Risk, Rule};
use crate::util;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    /// Never remove. Ordered first: the most restrictive action.
    Never,
    /// Remove only after a human says yes.
    Ask,
    /// Remove without asking.
    Auto,
}

impl Action {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Ask => "ask",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Profile {
    /// Regenerable items are removed without asking; the rest is asked.
    #[default]
    Auto,
    /// Every item is asked.
    Ask,
    /// Every item is asked once; the answer is remembered.
    PerDirectory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemoveMode {
    Delete,
    Trash,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AiBackend {
    /// On-device model when available, otherwise none.
    #[default]
    Auto,
    AppleFm,
    Claude,
    Codex,
    Gemini,
    Pi,
    None,
    #[serde(untagged)]
    Custom(String),
}

impl From<String> for AiBackend {
    fn from(name: String) -> Self {
        match name.as_str() {
            "auto" => Self::Auto,
            "apple-fm" => Self::AppleFm,
            "claude" => Self::Claude,
            "codex" => Self::Codex,
            "gemini" => Self::Gemini,
            "pi" => Self::Pi,
            "none" => Self::None,
            _ => Self::Custom(name),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SendPaths {
    #[default]
    HomeRelative,
    BasenameOnly,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RiskActions {
    pub regenerable: Option<Action>,
    pub redownloadable: Option<Action>,
    pub review: Option<Action>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathOverride {
    pub glob: String,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    #[serde(default)]
    pub profile: Profile,
    /// Items changed more recently than this are always asked.
    #[serde(default = "default_recent_window", with = "duration_text")]
    pub recent_window: Duration,
    #[serde(default)]
    pub risk: RiskActions,
    #[serde(default)]
    pub paths: Vec<PathOverride>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            profile: Profile::default(),
            recent_window: default_recent_window(),
            risk: RiskActions::default(),
            paths: Vec::new(),
        }
    }
}

fn default_recent_window() -> Duration {
    Duration::from_secs(24 * 60 * 60)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteConfig {
    /// How regenerable items are removed.
    #[serde(default = "default_regenerable_mode")]
    pub regenerable: RemoveMode,
    /// How everything else is removed.
    #[serde(default = "default_mode")]
    pub default: RemoveMode,
}

impl Default for DeleteConfig {
    fn default() -> Self {
        Self {
            regenerable: default_regenerable_mode(),
            default: default_mode(),
        }
    }
}

fn default_regenerable_mode() -> RemoveMode {
    RemoveMode::Delete
}

fn default_mode() -> RemoveMode {
    RemoveMode::Trash
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub backend: AiBackend,
    #[serde(default)]
    pub send_paths: SendPaths,
    /// Model passed to `claude --model`; the CLI's default when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claude_model: Option<String>,
    /// Model passed to `codex exec -m`; the CLI's default when unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gemini_model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pi_model: Option<String>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub adapters: std::collections::BTreeMap<String, AiAdapter>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiAdapter {
    pub program: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub delete: DeleteConfig,
    #[serde(default)]
    pub ai: AiConfig,
    /// Extra rules; a rule with a built-in id replaces the built-in.
    #[serde(default)]
    pub rules: Vec<Rule>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read { path: PathBuf, source: io::Error },
    #[error("invalid config {path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<toml::de::Error>,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
    #[error("cannot write {path}: {source}")]
    Write { path: PathBuf, source: io::Error },
}

impl Config {
    /// Loads the config file, or defaults when it does not exist.
    pub fn load(env: &Env) -> Result<Self, ConfigError> {
        let path = env.config_file();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => return Err(ConfigError::Read { path, source }),
        };
        Self::parse(&text).map_err(|e| match e {
            ConfigError::Parse { source, .. } => ConfigError::Parse { path, source },
            other => other,
        })
    }

    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(text).map_err(|source| ConfigError::Parse {
            path: PathBuf::new(),
            source: Box::new(source),
        })?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.policy.risk.review == Some(Action::Auto) {
            return Err(ConfigError::Invalid(
                "policy.risk.review cannot be \"auto\": review items always need a human"
                    .to_owned(),
            ));
        }
        for o in &self.policy.paths {
            globset::Glob::new(&o.glob).map_err(|e| {
                ConfigError::Invalid(format!("policy.paths glob {:?}: {e}", o.glob))
            })?;
        }
        for rule in &self.rules {
            if rule.risk == Risk::Protected {
                return Err(ConfigError::Invalid(format!(
                    "rule {:?}: \"protected\" is not a valid risk for a cleanup rule",
                    rule.id
                )));
            }
            if let crate::rules::Matcher::KnownPath { path } = &rule.matcher
                && (!path.starts_with("~/") || path.split('/').any(|c| c == ".."))
            {
                return Err(ConfigError::Invalid(format!(
                    "rule {:?}: known paths must start with ~/ and must not contain ..",
                    rule.id
                )));
            }
        }
        Ok(())
    }

    pub fn to_toml(&self) -> Result<String, ConfigError> {
        toml::to_string_pretty(self).map_err(|e| ConfigError::Invalid(e.to_string()))
    }

    /// Writes a commented default config if none exists. Returns its path.
    pub fn init(env: &Env) -> Result<PathBuf, ConfigError> {
        let path = env.config_file();
        if path.exists() {
            return Ok(path);
        }
        write_file(&path, DEFAULT_CONFIG.as_bytes())?;
        Ok(path)
    }

    /// How an item of `risk` is removed.
    pub fn remove_mode(&self, risk: Risk) -> RemoveMode {
        if risk == Risk::Regenerable {
            self.delete.regenerable
        } else {
            self.delete.default
        }
    }

    /// The effective mode used by plans, confirmations and execution.
    /// Personal files always go to Trash, independent of risk settings.
    pub fn remove_mode_for(&self, item: &crate::scan::Item) -> RemoveMode {
        if item.category.is_personal() {
            RemoveMode::Trash
        } else {
            self.remove_mode(item.risk)
        }
    }
}

const DEFAULT_CONFIG: &str = r#"# raccoon configuration. See `raccoon policy explain PATH` to see how a
# decision is made.

[policy]
# auto: regenerable items are removed without asking, the rest is asked.
# ask: every item is asked.
# per-directory: every item is asked once and the answer is remembered.
profile = "auto"
# Anything changed more recently than this is always asked.
recent_window = "24h"

# Sensitivity per risk class: "auto", "ask" or "never".
# "review" can never be "auto".
[policy.risk]
# regenerable = "auto"
# redownloadable = "ask"
# review = "ask"

# Per-path overrides; the longest matching glob wins.
# [[policy.paths]]
# glob = "~/work/**/node_modules"
# action = "auto"

[delete]
# "delete" frees space immediately, "trash" can be restored.
regenerable = "delete"
default = "trash"

[ai]
# Suggestions only: AI never changes what the policy allows.
# auto: the on-device Apple model when available, otherwise none.
# CLI adapters receive item metadata (paths, sizes, ages).
# auto | apple-fm | claude | codex | gemini | pi | none | a name in ai.adapters
backend = "auto"
# What is sent as the path: home-relative or basename-only.
send_paths = "home-relative"
# Models for the CLIs; each CLI's default when unset. A small model is
# plenty for this task and costs less.
# claude_model = "haiku"
# codex_model = "gpt-5-mini"
# gemini_model = "your-gemini-model"
# pi_model = "provider/model"
"#;

/// A remembered answer from per-directory mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Remembered {
    Always,
    Never,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEntry {
    pub path: PathBuf,
    pub answer: Remembered,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decisions {
    #[serde(default, rename = "decision")]
    pub entries: Vec<DecisionEntry>,
}

impl Decisions {
    pub fn load(env: &Env) -> Result<Self, ConfigError> {
        let path = env.decisions_file();
        match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text).map_err(|source| ConfigError::Parse {
                path,
                source: Box::new(source),
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Read { path, source }),
        }
    }

    pub fn save(&self, env: &Env) -> Result<(), ConfigError> {
        // Never write a file that failed to serialize: it would erase every
        // remembered answer.
        let text = toml::to_string_pretty(self).map_err(|e| ConfigError::Invalid(e.to_string()))?;
        write_file(&env.decisions_file(), text.as_bytes())
    }

    pub fn get(&self, path: &Path) -> Option<Remembered> {
        self.entries
            .iter()
            .find(|e| e.path == path)
            .map(|e| e.answer)
    }

    /// Records `answer` for `path`; `None` forgets it ("ask again").
    pub fn set(&mut self, path: &Path, answer: Option<Remembered>) {
        self.entries.retain(|e| e.path != path);
        if let Some(answer) = answer {
            self.entries.push(DecisionEntry {
                path: path.to_path_buf(),
                answer,
            });
        }
    }
}

fn write_file(path: &Path, contents: &[u8]) -> Result<(), ConfigError> {
    util::write_private_atomic(path, contents).map_err(|source| ConfigError::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// Serde adapter for durations written like `"24h"` or `"30m"`.
mod duration_text {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::time::format_duration(*value))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let text = String::deserialize(d)?;
        crate::time::parse_duration(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_text_parses_to_defaults() {
        let parsed = Config::parse(DEFAULT_CONFIG).unwrap();
        assert_eq!(parsed.policy.profile, Profile::Auto);
        assert_eq!(parsed.policy.recent_window, Duration::from_secs(86_400));
        assert_eq!(parsed.delete, DeleteConfig::default());
    }

    #[test]
    fn rejects_auto_for_review_risk() {
        let err = Config::parse("[policy.risk]\nreview = \"auto\"\n").unwrap_err();
        assert!(err.to_string().contains("review"), "{err}");
    }

    #[test]
    fn rejects_unknown_fields_and_bad_globs() {
        assert!(Config::parse("[policy]\nprofle = \"ask\"\n").is_err());
        let bad = "[[policy.paths]]\nglob = \"a[\"\naction = \"auto\"\n";
        assert!(Config::parse(bad).is_err());
    }

    #[test]
    fn rejects_protected_or_escaping_user_rules() {
        let protected = r#"
            [[rules]]
            id = "x"
            category = "other"
            risk = "protected"
            description = "x"
            platforms = ["macos", "linux"]
            matcher = { kind = "known-path", path = "~/x" }
        "#;
        assert!(Config::parse(protected).is_err());
        let escaping = protected
            .replace("\"protected\"", "\"regenerable\"")
            .replace("~/x", "~/../etc");
        assert!(Config::parse(&escaping).is_err());
        let absolute = protected
            .replace("\"protected\"", "\"regenerable\"")
            .replace("~/x", "/etc");
        assert!(Config::parse(&absolute).is_err());
    }

    #[test]
    fn init_writes_once_and_load_reads_it() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        assert_eq!(Config::load(&env).unwrap(), Config::default());
        let path = Config::init(&env).unwrap();
        fs::write(&path, "[policy]\nprofile = \"ask\"\n").unwrap();
        Config::init(&env).unwrap();
        assert_eq!(Config::load(&env).unwrap().policy.profile, Profile::Ask);
    }

    #[test]
    fn decisions_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        let mut d = Decisions::load(&env).unwrap();
        let p = env.home.join("proj/node_modules");
        d.set(&p, Some(Remembered::Never));
        d.save(&env).unwrap();
        let mut loaded = Decisions::load(&env).unwrap();
        assert_eq!(loaded.get(&p), Some(Remembered::Never));
        loaded.set(&p, None);
        assert_eq!(loaded.get(&p), None);
    }
}
