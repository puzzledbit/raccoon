//! Private review preferences and bounded, comparable metadata-only history.
use crate::{
    Env, Session,
    exec::Actor,
    scan::{Identity, Item, ScanReport},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{collections::BTreeMap, fs, io, path::PathBuf};

fn load<T: DeserializeOwned + Default>(env: &Env, name: &str) -> io::Result<T> {
    match fs::read(env.state_dir.join(name)) {
        Ok(bytes) => serde_json::from_slice(&bytes).map_err(io::Error::other),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(T::default()),
        Err(e) => Err(e),
    }
}
fn save(env: &Env, name: &str, value: &impl Serialize) -> io::Result<()> {
    crate::util::write_private_atomic(
        &env.state_dir.join(name),
        &serde_json::to_vec_pretty(value).map_err(io::Error::other)?,
    )
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionKind {
    Keep,
    Ignore,
    Snooze,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Exclusion {
    pub path: PathBuf,
    pub kind: ExclusionKind,
    pub until: Option<i64>,
    pub identity: Option<Identity>,
    #[serde(default)]
    pub modified_ns: Option<u64>,
    #[serde(default)]
    pub bytes: u64,
    #[serde(default)]
    pub newest_mtime: i64,
}
fn modified_ns(path: &std::path::Path) -> Option<u64> {
    fs::symlink_metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_nanos()
        .try_into()
        .ok()
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Alerts {
    pub enabled: bool,
    pub low_space_gib: u32,
    pub reminder_days: u32,
}
impl Default for Alerts {
    fn default() -> Self {
        Self {
            enabled: false,
            low_space_gib: 10,
            reminder_days: 30,
        }
    }
}
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Preferences {
    pub exclusions: Vec<Exclusion>,
    pub alerts: Alerts,
}
impl Preferences {
    pub fn load(env: &Env) -> io::Result<Self> {
        load(env, "review-preferences.json")
    }
    pub fn reason(&self, item: &Item, now: i64) -> Option<&'static str> {
        self.exclusions.iter().find_map(|e| match e.kind {
            ExclusionKind::Keep if e.path == item.path => Some("You chose Keep for this file"),
            ExclusionKind::Ignore if item.path.starts_with(&e.path) => {
                Some("You ignored this folder")
            }
            ExclusionKind::Snooze
                if e.path == item.path
                    && e.until.is_some_and(|t| t > now)
                    && e.identity.is_some_and(|mut saved| {
                        // Legacy exclusions may only keep more, never grant
                        // removal authority. Old plans still require a rescan.
                        saved.kind = saved.kind.or(item.identity.kind);
                        saved == item.identity
                    })
                    && e.bytes == item.bytes
                    && e.newest_mtime == item.newest_mtime
                    && e.modified_ns.is_some()
                    && e.modified_ns == modified_ns(&item.path) =>
            {
                Some("Snoozed for 30 days; changed files appear again")
            }
            _ => None,
        })
    }
    pub fn save(&self, env: &Env, actor: &Actor) -> io::Result<()> {
        if !actor.is_human() {
            return Err(io::Error::other("Review preferences require a human"));
        }
        if self.alerts.low_space_gib == 0
            || self.alerts.low_space_gib > 100_000
            || self.alerts.reminder_days == 0
            || self.alerts.reminder_days > 365
        {
            return Err(io::Error::other("Choose 1–100000 GiB and 1–365 days"));
        }
        save(env, "review-preferences.json", self)
    }
    pub fn set(&mut self, item: &Item, kind: ExclusionKind, now: i64) {
        let path = if kind == ExclusionKind::Ignore {
            item.path.parent().unwrap_or(&item.path).to_owned()
        } else {
            item.path.clone()
        };
        self.exclusions.retain(|e| e.path != path);
        self.exclusions.push(Exclusion {
            modified_ns: modified_ns(&path),
            path,
            kind,
            until: (kind == ExclusionKind::Snooze).then(|| now.saturating_add(30 * 86400)),
            identity: (kind == ExclusionKind::Snooze).then_some(item.identity),
            bytes: item.bytes,
            newest_mtime: item.newest_mtime,
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub at: i64,
    pub coverage: String,
    pub total: u64,
    pub files: BTreeMap<PathBuf, u64>,
    pub available: Option<u64>,
    #[serde(default)]
    pub limited: bool,
}
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct History {
    pub samples: Vec<Sample>,
}
#[derive(Debug, Serialize)]
pub struct Change {
    pub path: PathBuf,
    pub bytes: i64,
}
#[derive(Debug, Serialize)]
pub struct Growth {
    pub baseline: Option<i64>,
    pub latest: Option<i64>,
    pub allocation_change: Option<i64>,
    pub changes: Vec<Change>,
    pub samples: usize,
}
impl History {
    pub fn load(env: &Env) -> io::Result<Self> {
        load(env, "usage-history.json")
    }
    pub fn record(session: &Session, report: &ScanReport, at: i64) -> io::Result<()> {
        if report.cancelled || !report.warnings.is_empty() {
            return Ok(());
        }
        let mut history = Self::load(&session.env)?;
        let mut roots = report.roots.clone();
        roots.sort();
        let coverage =
            serde_json::to_string(&(roots, session.catalog.rules())).map_err(io::Error::other)?;
        let mut files = report
            .items
            .iter()
            .map(|i| (i.path.clone(), i.bytes))
            .collect::<Vec<_>>();
        files.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let limited = files.len() > 1000;
        files.truncate(1000);
        history.samples.push(Sample {
            at,
            coverage,
            total: report.items.iter().map(|i| i.bytes).sum(),
            files: files.into_iter().collect(),
            available: crate::explore::volume_usage(&session.env.home)
                .ok()
                .map(|v| v.available),
            limited,
        });
        if history.samples.len() > 60 {
            history.samples.drain(..history.samples.len() - 60);
        }
        save(&session.env, "usage-history.json", &history)
    }
    pub fn growth(&self) -> Growth {
        let latest = self.samples.last();
        let previous = latest.and_then(|last| {
            self.samples
                .iter()
                .rev()
                .skip(1)
                .find(|s| s.coverage == last.coverage)
        });
        let mut result = Growth {
            baseline: previous.map(|s| s.at),
            latest: latest.map(|s| s.at),
            allocation_change: None,
            changes: Vec::new(),
            samples: self.samples.len(),
        };
        if let (Some(a), Some(b)) = (previous, latest) {
            let delta = |before: u64, after: u64| {
                i64::try_from(i128::from(after) - i128::from(before))
                    .unwrap_or(if after >= before { i64::MAX } else { i64::MIN })
            };
            result.allocation_change = Some(delta(a.total, b.total));
            for (path, size) in &b.files {
                if a.limited && !a.files.contains_key(path) {
                    continue;
                }
                let change = delta(a.files.get(path).copied().unwrap_or(0), *size);
                if change != 0 {
                    result.changes.push(Change {
                        path: path.clone(),
                        bytes: change,
                    });
                }
            }
            for (path, size) in &a.files {
                if !b.limited && !b.files.contains_key(path) {
                    result.changes.push(Change {
                        path: path.clone(),
                        bytes: delta(*size, 0),
                    });
                }
            }
            result
                .changes
                .sort_by_key(|c| std::cmp::Reverse(c.bytes.unsigned_abs()));
            result.changes.truncate(20);
        }
        result
    }
}
