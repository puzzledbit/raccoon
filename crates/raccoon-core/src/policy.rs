//! Turning an [`Item`] into an [`Action`] under the user's policy, with an
//! explanation of every step that influenced the result.

use globset::{GlobBuilder, GlobMatcher};
use serde::{Deserialize, Serialize};

use crate::config::{Action, Config, ConfigError, Decisions, Profile, Remembered};
use crate::env::Env;
use crate::git::GitStatus;
use crate::protect;
use crate::rules::Risk;
use crate::scan::Item;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Protection,
    Profile,
    RiskSetting,
    Remembered,
    PathOverride,
    RiskCeiling,
    OtherDevice,
    RecentlyModified,
    Git,
    Contents,
}

impl Source {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Protection => "protection",
            Self::Profile => "profile",
            Self::RiskSetting => "risk_setting",
            Self::Remembered => "remembered",
            Self::PathOverride => "path_override",
            Self::RiskCeiling => "risk_ceiling",
            Self::OtherDevice => "other_device",
            Self::RecentlyModified => "recently_modified",
            Self::Git => "git",
            Self::Contents => "contents",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    pub source: Source,
    /// The action after this step was applied.
    pub action: Action,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub action: Action,
    pub trace: Vec<Step>,
}

impl Decision {
    fn push(&mut self, source: Source, action: Action, detail: impl Into<String>) {
        self.action = action;
        self.trace.push(Step {
            source,
            action,
            detail: detail.into(),
        });
    }

    /// Lowers the action to at most `cap`, recording why.
    fn cap(&mut self, source: Source, cap: Action, detail: impl Into<String>) {
        if self.action > cap {
            self.push(source, cap, detail);
        }
    }

    /// The explanation of the final step.
    pub fn reason(&self) -> &str {
        self.trace.last().map_or("", |s| s.detail.as_str())
    }
}

/// An item with the policy's decision about it.
#[derive(Debug, Clone, Serialize)]
pub struct Decided<'a> {
    #[serde(serialize_with = "crate::document::display_item")]
    pub item: &'a Item,
    pub action: Action,
    pub reason: String,
}

/// The most permissive action a risk class can ever reach.
pub const fn ceiling(risk: Risk) -> Action {
    match risk {
        Risk::Regenerable | Risk::Redownloadable => Action::Auto,
        Risk::Review => Action::Ask,
        Risk::Protected => Action::Never,
    }
}

#[derive(Debug)]
pub struct Policy<'a> {
    env: &'a Env,
    config: &'a Config,
    decisions: &'a Decisions,
    overrides: Vec<(GlobMatcher, &'a str, Action)>,
    preferences: crate::insights::Preferences,
}

impl<'a> Policy<'a> {
    pub fn new(
        env: &'a Env,
        config: &'a Config,
        decisions: &'a Decisions,
    ) -> Result<Self, ConfigError> {
        let overrides = config
            .policy
            .paths
            .iter()
            .map(|o| {
                let pattern = env.expand(&o.glob);
                GlobBuilder::new(&pattern.to_string_lossy())
                    .literal_separator(true)
                    // APFS is case-insensitive by default: `~/Work` and
                    // `~/work` are the same directory.
                    .case_insensitive(cfg!(target_os = "macos"))
                    .build()
                    .map(|g| (g.compile_matcher(), o.glob.as_str(), o.action))
                    .map_err(|e| {
                        ConfigError::Invalid(format!("policy.paths glob {:?}: {e}", o.glob))
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            env,
            config,
            decisions,
            overrides,
            preferences: crate::insights::Preferences::load(env)
                .map_err(|e| ConfigError::Invalid(format!("review preferences: {e}")))?,
        })
    }

    pub fn config(&self) -> &Config {
        self.config
    }

    /// Decides every item, keeping the final reason for display.
    pub fn decide_all<'i>(&self, items: &'i [Item], now: i64) -> Vec<Decided<'i>> {
        items
            .iter()
            .map(|item| {
                let d = self.decide(item, now);
                Decided {
                    item,
                    action: d.action,
                    reason: d.reason().to_owned(),
                }
            })
            .collect()
    }

    /// Decides what may happen to `item` at time `now` (Unix seconds).
    pub fn decide(&self, item: &Item, now: i64) -> Decision {
        let mut d = Decision {
            action: Action::Never,
            trace: Vec::new(),
        };

        if item.risk == Risk::Protected || item.category.is_managed() {
            d.push(
                Source::Protection,
                Action::Never,
                crate::inventory::guidance(item.category),
            );
            return d;
        }

        let protection =
            if item.category.is_personal() && crate::personal::in_scope(self.env, &item.path) {
                protect::check_personal_static(self.env, &item.path)
            } else {
                protect::check_static(self.env, &item.path, item.artifact)
            };
        if let Err(refusal) = protection {
            d.push(Source::Protection, Action::Never, refusal.to_string());
            return d;
        }

        let profile = self.config.policy.profile;
        if let Some(reason) = self.preferences.reason(item, now) {
            d.push(Source::Remembered, Action::Never, reason);
            return d;
        }
        let base = match (profile, item.risk) {
            (Profile::Auto, Risk::Regenerable) => Action::Auto,
            (_, Risk::Protected) => Action::Never,
            _ => Action::Ask,
        };
        let detail = match (profile, base) {
            (Profile::Auto, Action::Auto) => {
                "the auto profile cleans regenerable items without asking".to_owned()
            }
            (Profile::Auto, _) => format!(
                "the auto profile asks before cleaning {} items",
                item.risk.as_str()
            ),
            (Profile::Ask, _) => "the ask profile asks before cleaning anything".to_owned(),
            (Profile::PerDirectory, _) => {
                "the per-directory profile asks once per directory".to_owned()
            }
        };
        d.push(Source::Profile, base, detail);

        let configured = match item.risk {
            Risk::Regenerable => self.config.policy.risk.regenerable,
            Risk::Redownloadable => self.config.policy.risk.redownloadable,
            Risk::Review => self.config.policy.risk.review,
            Risk::Protected => None,
        };
        if let Some(action) = configured {
            d.push(
                Source::RiskSetting,
                action,
                format!("policy.risk.{} = {}", item.risk.as_str(), action.as_str()),
            );
        }

        // "never" is always honored. "always" only counts in the
        // per-directory profile, where answering is the intended workflow.
        match self.decisions.get(&item.path) {
            Some(Remembered::Always) if profile == Profile::PerDirectory => d.push(
                Source::Remembered,
                Action::Auto,
                "you chose to always clean this",
            ),
            Some(Remembered::Never) => d.push(
                Source::Remembered,
                Action::Never,
                "you chose to never clean this",
            ),
            _ => {}
        }

        let path = item.path.to_string_lossy();
        let best = self
            .overrides
            .iter()
            .enumerate()
            .filter(|(_, (m, _, _))| m.is_match(path.as_ref()))
            // Longest glob wins; on a tie the later entry wins.
            .max_by_key(|(i, (_, glob, _))| (glob.len(), *i));
        if let Some((_, (_, glob, action))) = best {
            d.push(
                Source::PathOverride,
                *action,
                format!("policy.paths {glob:?} = {}", action.as_str()),
            );
        }

        self.apply_limits(&mut d, item, now);
        d
    }

    /// Steps that can only lower the action: risk ceiling, other volumes,
    /// recent changes, and what the directory contains.
    fn apply_limits(&self, d: &mut Decision, item: &Item, now: i64) {
        if item.category == crate::rules::Category::IncompleteDownloads
            && now.saturating_sub(item.newest_mtime) < crate::inventory::DOWNLOAD_STALE_SECONDS
        {
            d.cap(
                Source::RecentlyModified,
                Action::Never,
                "download changed within seven days; it may still be active",
            );
        }
        if item.category.is_personal() {
            d.cap(
                Source::RiskCeiling,
                Action::Ask,
                "personal files always require review and go to Trash",
            );
        }
        let cap = ceiling(item.risk);
        d.cap(
            Source::RiskCeiling,
            cap,
            format!("{} items are at most {}", item.risk.as_str(), cap.as_str()),
        );

        if item.identity.dev != self.env.home_dev {
            d.cap(
                Source::OtherDevice,
                Action::Ask,
                "on a different volume than your home directory",
            );
        }

        let window = i64::try_from(self.config.policy.recent_window.as_secs()).unwrap_or(i64::MAX);
        if now.saturating_sub(item.newest_mtime) < window {
            d.cap(
                Source::RecentlyModified,
                Action::Ask,
                "changed within the recent window",
            );
        }

        if item.unreadable > 0 {
            d.cap(
                Source::Contents,
                Action::Ask,
                "some contents could not be inspected",
            );
        }
        if item.foreign_mounts > 0 {
            d.push(Source::Contents, Action::Never, "contains a mount point");
        } else if item.artifact && item.contains_git {
            d.push(Source::Contents, Action::Never, "contains a git repository");
        }

        match &item.git {
            Some(GitStatus::Tracked) => {
                d.push(Source::Git, Action::Never, "contains files tracked by git");
            }
            Some(GitStatus::Unknown { reason }) => {
                d.cap(
                    Source::Git,
                    Action::Ask,
                    format!("git status unknown: {reason}"),
                );
            }
            _ => {}
        }
        if item.category == crate::rules::Category::IncompleteDownloads && d.action == Action::Ask {
            d.push(Source::Contents, Action::Ask, "download unchanged for at least seven days; confirm it has stopped and is abandoned before moving it to Trash");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::*;
    use crate::config::PathOverride;

    const NOW: i64 = 1_800_000_000;
    const OLD: i64 = NOW - 30 * 86_400;

    struct Fixture {
        _dir: tempfile::TempDir,
        env: Env,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        Fixture { _dir: dir, env }
    }

    fn item(env: &Env, path: PathBuf, risk: Risk, artifact: bool) -> Item {
        Item {
            newest_mtime: OLD,
            ..Item::fixture(env, path, risk, artifact)
        }
    }

    fn decide(env: &Env, config: &Config, decisions: &Decisions, item: &Item) -> Action {
        Policy::new(env, config, decisions)
            .unwrap()
            .decide(item, NOW)
            .action
    }

    #[test]
    fn profile_by_risk_table() {
        let f = fixture();
        let path = f.env.home.join("p/node_modules");
        let cases = [
            (Profile::Auto, Risk::Regenerable, Action::Auto),
            (Profile::Auto, Risk::Redownloadable, Action::Ask),
            (Profile::Auto, Risk::Review, Action::Ask),
            (Profile::Ask, Risk::Regenerable, Action::Ask),
            (Profile::Ask, Risk::Redownloadable, Action::Ask),
            (Profile::PerDirectory, Risk::Regenerable, Action::Ask),
            (Profile::PerDirectory, Risk::Review, Action::Ask),
        ];
        for (profile, risk, expected) in cases {
            let mut config = Config::default();
            config.policy.profile = profile;
            let got = decide(
                &f.env,
                &config,
                &Decisions::default(),
                &item(&f.env, path.clone(), risk, true),
            );
            assert_eq!(got, expected, "{profile:?} {risk:?}");
        }
    }

    #[test]
    fn risk_settings_are_capped_by_ceiling() {
        let f = fixture();
        let mut config = Config::default();
        config.policy.risk.redownloadable = Some(Action::Auto);
        config.policy.risk.regenerable = Some(Action::Never);
        let p = f.env.home.join("x");
        let d = Decisions::default();
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, p.clone(), Risk::Redownloadable, false)
            ),
            Action::Auto
        );
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, p, Risk::Regenerable, false)
            ),
            Action::Never
        );
    }

    #[test]
    fn path_override_longest_glob_wins_and_review_never_auto() {
        let f = fixture();
        let mut config = Config::default();
        config.policy.paths = vec![
            PathOverride {
                glob: "~/**".to_owned(),
                action: Action::Never,
            },
            PathOverride {
                glob: "~/work/**/node_modules".to_owned(),
                action: Action::Auto,
            },
        ];
        let d = Decisions::default();
        let work = f.env.home.join("work/a/node_modules");
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, work.clone(), Risk::Redownloadable, true)
            ),
            Action::Auto
        );
        assert_eq!(
            decide(&f.env, &config, &d, &item(&f.env, work, Risk::Review, true)),
            Action::Ask
        );
        let other = f.env.home.join("play/node_modules");
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, other, Risk::Regenerable, true)
            ),
            Action::Never
        );
    }

    #[test]
    fn remembered_answers_apply_before_overrides() {
        let f = fixture();
        let mut config = Config::default();
        config.policy.profile = Profile::PerDirectory;
        let p = f.env.home.join("a/target");
        let mut d = Decisions::default();
        d.set(&p, Some(Remembered::Always));
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, p.clone(), Risk::Regenerable, true)
            ),
            Action::Auto
        );
        d.set(&p, Some(Remembered::Never));
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, p, Risk::Regenerable, true)
            ),
            Action::Never
        );
    }

    #[test]
    fn recent_changes_downgrade_auto_to_ask() {
        let f = fixture();
        let config = Config::default();
        let mut it = item(&f.env, f.env.home.join("a/target"), Risk::Regenerable, true);
        it.newest_mtime = NOW - 60;
        assert_eq!(
            decide(&f.env, &config, &Decisions::default(), &it),
            Action::Ask
        );
        let mut short = config.clone();
        short.policy.recent_window = Duration::from_secs(30);
        assert_eq!(
            decide(&f.env, &short, &Decisions::default(), &it),
            Action::Auto
        );
    }

    #[test]
    fn git_tracked_is_never_and_unknown_is_at_most_ask() {
        let f = fixture();
        let config = Config::default();
        let d = Decisions::default();
        let mut it = item(&f.env, f.env.home.join("a/build"), Risk::Regenerable, true);
        it.git = Some(GitStatus::Tracked);
        assert_eq!(decide(&f.env, &config, &d, &it), Action::Never);
        it.git = Some(GitStatus::Unknown {
            reason: "x".to_owned(),
        });
        assert_eq!(decide(&f.env, &config, &d, &it), Action::Ask);
    }

    #[test]
    fn protections_win_over_everything() {
        let f = fixture();
        let mut config = Config::default();
        config.policy.paths = vec![PathOverride {
            glob: "**".to_owned(),
            action: Action::Auto,
        }];
        let mut d = Decisions::default();
        let ssh = f.env.home.join(".ssh/cache");
        d.set(&ssh, Some(Remembered::Always));
        let decision = Policy::new(&f.env, &config, &d)
            .unwrap()
            .decide(&item(&f.env, ssh, Risk::Regenerable, false), NOW);
        assert_eq!(decision.action, Action::Never);
        assert_eq!(decision.trace.len(), 1);
        assert_eq!(decision.trace[0].source, Source::Protection);
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, Path::new("/etc/x").into(), Risk::Regenerable, false)
            ),
            Action::Never
        );
    }

    #[test]
    fn trace_explains_each_step() {
        let f = fixture();
        let mut config = Config::default();
        config.policy.risk.redownloadable = Some(Action::Auto);
        let mut it = item(
            &f.env,
            f.env.home.join("a/.venv"),
            Risk::Redownloadable,
            true,
        );
        it.newest_mtime = NOW;
        let decision = Policy::new(&f.env, &config, &Decisions::default())
            .unwrap()
            .decide(&it, NOW);
        let sources: Vec<_> = decision.trace.iter().map(|s| s.source).collect();
        assert_eq!(
            sources,
            vec![
                Source::Profile,
                Source::RiskSetting,
                Source::RecentlyModified
            ]
        );
        assert_eq!(decision.action, Action::Ask);
    }

    #[test]
    fn remembered_always_only_counts_in_per_directory_profile() {
        let f = fixture();
        let p = f.env.home.join("a/.venv");
        let mut d = Decisions::default();
        d.set(&p, Some(Remembered::Always));
        let config = Config::default();
        assert_eq!(
            decide(
                &f.env,
                &config,
                &d,
                &item(&f.env, p, Risk::Redownloadable, true)
            ),
            Action::Ask
        );
    }

    #[test]
    fn nested_git_and_mount_points_are_never_removed() {
        let f = fixture();
        let config = Config::default();
        let d = Decisions::default();
        let mut it = item(
            &f.env,
            f.env.home.join("a/node_modules"),
            Risk::Regenerable,
            true,
        );
        it.contains_git = true;
        assert_eq!(decide(&f.env, &config, &d, &it), Action::Never);
        it.contains_git = false;
        it.foreign_mounts = 1;
        assert_eq!(decide(&f.env, &config, &d, &it), Action::Never);
    }

    #[test]
    fn items_on_other_volumes_are_at_most_ask() {
        let f = fixture();
        let mut it = item(&f.env, f.env.home.join("a/target"), Risk::Regenerable, true);
        it.identity.dev = f.env.home_dev + 1;
        let decision = Policy::new(&f.env, &Config::default(), &Decisions::default())
            .unwrap()
            .decide(&it, NOW);
        assert_eq!(decision.action, Action::Ask);
        assert_eq!(decision.trace.last().unwrap().source, Source::OtherDevice);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn path_globs_ignore_case_on_macos() {
        let f = fixture();
        let mut config = Config::default();
        config.policy.paths = vec![PathOverride {
            glob: "~/Work/**".to_owned(),
            action: Action::Never,
        }];
        let it = item(
            &f.env,
            f.env.home.join("work/app/target"),
            Risk::Regenerable,
            true,
        );
        assert_eq!(
            decide(&f.env, &config, &Decisions::default(), &it),
            Action::Never
        );
    }

    #[test]
    fn uninspected_contents_are_at_most_ask() {
        let f = fixture();
        let mut it = item(&f.env, f.env.home.join("a/target"), Risk::Regenerable, true);
        it.unreadable = 1;
        assert_eq!(
            decide(&f.env, &Config::default(), &Decisions::default(), &it),
            Action::Ask
        );
    }

    /// AC6: every profile × risk × path override × recent-window combination,
    /// checked against the rules as written in the spec (§5).
    #[test]
    fn full_policy_matrix_matches_spec() {
        let f = fixture();
        let profiles = [Profile::Auto, Profile::Ask, Profile::PerDirectory];
        let risks = [Risk::Regenerable, Risk::Redownloadable, Risk::Review];
        let overrides = [
            None,
            Some(Action::Auto),
            Some(Action::Ask),
            Some(Action::Never),
        ];
        let path = f.env.home.join("w/p/target");
        let mut checked = 0;
        for profile in profiles {
            for risk in risks {
                for over in overrides {
                    for recent in [false, true] {
                        let mut config = Config::default();
                        config.policy.profile = profile;
                        if let Some(action) = over {
                            config.policy.paths = vec![PathOverride {
                                glob: "~/w/**".to_owned(),
                                action,
                            }];
                        }
                        let mut it = item(&f.env, path.clone(), risk, true);
                        if recent {
                            it.newest_mtime = NOW - 60;
                        }
                        // Spec §5: profile default, then override, capped by
                        // the risk ceiling, then recent changes cap at ask.
                        let base = if profile == Profile::Auto && risk == Risk::Regenerable {
                            Action::Auto
                        } else {
                            Action::Ask
                        };
                        let mut expected = over.unwrap_or(base).min(ceiling(risk));
                        if recent {
                            expected = expected.min(Action::Ask);
                        }
                        let got = decide(&f.env, &config, &Decisions::default(), &it);
                        assert_eq!(
                            got, expected,
                            "{profile:?} {risk:?} {over:?} recent={recent}"
                        );
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 72);
    }
}
