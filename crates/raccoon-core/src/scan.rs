//! Finding cleanup candidates: known caches, build artifacts and personal files
//! found by walking the scan roots in parallel.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::env::Env;
use crate::git::{self, GitStatus};
use crate::group::{self, GroupRef};
use crate::protect;
use crate::rules::{Catalog, Category, Risk, Rule, markers_present};
use crate::size::{self, Progress};
use crate::util;

/// Directory identity used to detect that an item changed between scan and
/// removal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub dev: u64,
    pub ino: u64,
    pub mtime: i64,
    /// Creation time in nanoseconds since the epoch, where the file system
    /// records it (APFS; ext4 and others through statx). A directory
    /// deleted and recreated within a second can get the same inode back
    /// (common on ext4) and normally a different creation time. Timestamp
    /// resolution varies; it is not a uniqueness guarantee. Absent where
    /// the file system does not record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_ns: Option<i64>,
    /// Old plans omit this and must be refreshed before use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<ObjectKind>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Directory,
    RegularFile,
    Symlink,
    Other,
}

impl Identity {
    pub fn of(path: &Path) -> std::io::Result<Self> {
        Ok(Self::from_metadata(&fs::symlink_metadata(path)?))
    }

    pub fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            mtime: meta.mtime(),
            kind: Some(if meta.is_dir() {
                ObjectKind::Directory
            } else if meta.is_file() {
                ObjectKind::RegularFile
            } else if meta.file_type().is_symlink() {
                ObjectKind::Symlink
            } else {
                ObjectKind::Other
            }),
            created_ns: meta
                .created()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .and_then(|d| i64::try_from(d.as_nanos()).ok()),
        }
    }

    /// Whether `now` is the same file system object (device, inode and
    /// creation time and object kind), whatever happened to its contents.
    pub fn same_object(&self, now: &Self) -> bool {
        self.dev == now.dev
            && self.ino == now.ino
            && self.created_ns == now.created_ns
            && self.kind == now.kind
    }

    /// Whether `now` (measured again) is still the directory this identity
    /// was taken from, allowing its contents' mtime to move by `tolerance`.
    pub fn same_as(&self, now: &Self, tolerance: i64) -> bool {
        self.dev == now.dev
            && self.ino == now.ino
            && now.mtime <= self.mtime + tolerance
            // Both absent only where the file system does not record it. A
            // plan or queued item without it on a file system that has it
            // is treated as changed, so leaving it out of a plan cannot
            // weaken the check.
            && self.created_ns == now.created_ns
            && self.kind == now.kind
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// Stable id: derived from the path and rule.
    pub id: String,
    pub path: PathBuf,
    pub rule_id: String,
    pub category: Category,
    pub risk: Risk,
    pub artifact: bool,
    pub bytes: u64,
    pub files: u64,
    /// Newest modification time (Unix seconds) in the tree.
    pub newest_mtime: i64,
    pub identity: Identity,
    /// Only checked for build artifacts; `None` for cache locations.
    pub git: Option<GitStatus>,
    /// A `.git` directory or file exists somewhere inside the tree.
    pub contains_git: bool,
    /// Mount points (other devices) found inside the tree.
    pub foreign_mounts: u64,
    /// Entries that could not be read while measuring.
    pub unreadable: u64,
    /// Set by the scan when this item is shown in a group; never part of
    /// the checks before removal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<GroupRef>,
}

#[cfg(test)]
impl Item {
    /// A synthetic item on the home device, old enough not to be "recent".
    pub(crate) fn fixture(env: &Env, path: PathBuf, risk: Risk, artifact: bool) -> Self {
        Self {
            id: item_id(&path, "test"),
            path,
            rule_id: "test".to_owned(),
            category: Category::Other,
            risk,
            artifact,
            bytes: 10,
            files: 1,
            newest_mtime: 0,
            identity: Identity {
                dev: env.home_dev,
                ino: 0,
                mtime: 0,
                created_ns: None,
                kind: Some(ObjectKind::Directory),
            },
            git: artifact.then_some(GitStatus::Untracked),
            contains_git: false,
            foreign_mounts: 0,
            unreadable: 0,
            group: None,
        }
    }
}

pub fn item_id(path: &Path, rule_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(path.as_os_str().as_encoded_bytes());
    hasher.update([0]);
    hasher.update(rule_id.as_bytes());
    hex::encode(&hasher.finalize()[..8])
}

#[derive(Debug, Clone, Default)]
pub struct ScanOptions {
    /// Directories to search for cleanup candidates. Empty means the home dir.
    pub roots: Vec<PathBuf>,
    /// Drop items smaller than this.
    pub min_bytes: u64,
    /// Restrict to these rule ids.
    pub rules: Option<HashSet<String>>,
    pub cancel: Arc<AtomicBool>,
    pub progress: Arc<Progress>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanWarning {
    #[serde(serialize_with = "crate::document::display_path")]
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanReport {
    pub roots: Vec<PathBuf>,
    pub items: Vec<Item>,
    pub warnings: Vec<ScanWarning>,
    pub elapsed_ms: u64,
    pub cancelled: bool,
}

impl ScanReport {
    pub fn retain_filter(&mut self, filter: &crate::filter::Filter) {
        self.items.retain(|item| filter.matches_item(item));
    }
}

/// Home-relative directories never descended into while looking for
/// artifacts or personal files: they hold application data and are covered by
/// known-path rules where relevant.
const WALK_SKIP: &[&str] = &[
    "Library",
    ".Trash",
    ".cache",
    ".local/share/Trash",
    ".local/state/raccoon",
    ".cargo",
    ".rustup",
    ".npm",
    ".gradle",
    ".m2",
    ".bun",
    ".ollama",
    ".docker",
    ".vscode/extensions",
    "go/pkg/mod",
];

/// Removes roots nested inside other roots so nothing is walked twice.
fn distinct_roots(mut roots: Vec<PathBuf>) -> Vec<PathBuf> {
    roots.sort();
    roots.dedup();
    let mut kept: Vec<PathBuf> = Vec::with_capacity(roots.len());
    for root in roots {
        if !kept.iter().any(|k| root.starts_with(k)) {
            kept.push(root);
        }
    }
    kept
}

pub fn scan(env: &Env, catalog: &Catalog, opts: &ScanOptions) -> ScanReport {
    let started = Instant::now();
    let roots = if opts.roots.is_empty() {
        vec![env.home.clone()]
    } else {
        distinct_roots(opts.roots.clone())
    };
    let wanted = |rule: &Rule| opts.rules.as_ref().is_none_or(|ids| ids.contains(&rule.id));
    let sink = Sink::default();
    let inventory = crate::inventory::discover(env, &roots, opts.roots.is_empty(), &opts.cancel);
    for warning in &inventory.warnings {
        sink.warn(&warning.path, &warning.message);
    }
    let claimed: Vec<PathBuf> = inventory
        .candidates
        .iter()
        .map(|candidate| candidate.path.clone())
        .collect();

    let mut known: Vec<(&Rule, PathBuf)> = catalog
        .known_paths()
        .filter(|(rule, _)| wanted(rule))
        .map(|(rule, rel)| (rule, env.expand(rel)))
        .filter(|(_, path)| roots.iter().any(|root| path.starts_with(root)))
        .filter(|(_, path)| {
            !claimed
                .iter()
                .any(|managed| path.starts_with(managed) || managed.starts_with(path))
        })
        .collect();
    known.sort_by(|a, b| a.1.cmp(&b.1));
    let known_paths: HashSet<PathBuf> = catalog.known_paths().map(|(_, p)| env.expand(p)).collect();

    let artifacts: Vec<ArtifactRule<'_>> = catalog
        .artifacts()
        .map(|(rule, name, markers)| ArtifactRule {
            rule,
            name: OsString::from(name),
            markers,
        })
        .collect();

    let personal: Vec<&Rule> = catalog
        .rules()
        .iter()
        .filter(|r| r.is_personal_file() && wanted(r))
        .collect();
    let walker = Walker {
        env,
        opts,
        artifacts: &artifacts,
        personal: &personal,
        catalog,
        skip: WALK_SKIP
            .iter()
            .map(|rel| env.home.join(rel))
            .filter(|p| !roots.contains(p))
            .chain(known_paths)
            .chain(claimed)
            .collect(),
        sink: &sink,
    };

    rayon::scope(|s| {
        s.spawn(|_| walker.add_inventory(&inventory.candidates));
        s.spawn(|_| {
            known.par_iter().for_each(|(rule, path)| {
                if fs::symlink_metadata(path).is_ok_and(|m| m.is_dir()) {
                    walker.add(rule, path);
                }
            });
        });
        for root in &roots {
            let walker = &walker;
            s.spawn(move |_| walker.walk_root(root));
        }
    });

    let Sink { items, warnings } = sink;
    let mut items = items.into_inner().unwrap_or_else(PoisonError::into_inner);
    let mut warnings = warnings
        .into_inner()
        .unwrap_or_else(PoisonError::into_inner);
    items.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    let mut seen = HashSet::new();
    items.retain(|i| seen.insert(i.id.clone()));
    group::assign(&mut items, catalog, &roots, &env.home);
    warnings.sort_by(|a, b| a.path.cmp(&b.path));
    ScanReport {
        roots,
        items,
        warnings,
        elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        cancelled: opts.cancel.load(Ordering::Relaxed),
    }
}

/// Builds a fresh [`Item`] for one path, including its git status. Used to
/// re-check plan entries right before removal.
pub fn inspect(rule: &Rule, path: &Path, cancel: &AtomicBool) -> std::io::Result<Item> {
    let mut item = measure_item(rule, path, &Progress::default(), cancel)?;
    item.git = (item.artifact || rule.is_personal_file()).then(|| git::tracked_status(path));
    Ok(item)
}

/// Apply-only inspection of the already checked target.
pub(crate) fn inspect_open(
    rule: &Rule,
    path: &Path,
    target: &crate::fsat::Target,
    meta: &fs::Metadata,
) -> std::io::Result<Item> {
    let identity = Identity::from_metadata(meta);
    let usage = if rule.is_personal_file() {
        personal_usage(meta)?
    } else {
        size::measure_open(target.directory(), meta, rule.managed_git)?
    };
    let mut item = measured_item(rule, path, identity, usage);
    if item.artifact || rule.is_personal_file() {
        item.git = Some(git::tracked_status_open(target.parent(), path));
    }
    Ok(item)
}

/// Like [`inspect`] but without asking git; `git` is left `None`.
fn measure_item(
    rule: &Rule,
    path: &Path,
    progress: &Progress,
    cancel: &AtomicBool,
) -> std::io::Result<Item> {
    let meta = fs::symlink_metadata(path)?;
    let identity = Identity::from_metadata(&meta);
    let usage = if rule.is_personal_file() {
        let usage = personal_usage(&meta)?;
        progress.files.fetch_add(1, Ordering::Relaxed);
        progress.bytes.fetch_add(usage.bytes, Ordering::Relaxed);
        usage
    } else {
        size::measure_with(path, rule.managed_git, progress, cancel)
    };
    Ok(measured_item(rule, path, identity, usage))
}

fn personal_usage(meta: &fs::Metadata) -> std::io::Result<size::Usage> {
    if !meta.is_file() || util::is_dataless(meta) {
        return Err(std::io::Error::other("not a local regular file"));
    }
    Ok(size::Usage {
        bytes: meta.blocks() * 512,
        files: 1,
        newest_mtime: meta.mtime(),
        ..size::Usage::default()
    })
}

fn measured_item(rule: &Rule, path: &Path, identity: Identity, usage: size::Usage) -> Item {
    let artifact = rule.is_project_artifact();
    Item {
        id: item_id(path, &rule.id),
        path: path.to_path_buf(),
        rule_id: rule.id.clone(),
        category: rule.category,
        risk: if rule.is_inventory() {
            Risk::Protected
        } else if rule.is_personal_file() {
            rule.risk.max(Risk::Review)
        } else {
            rule.risk
        },
        artifact,
        bytes: usage.bytes,
        files: usage.files,
        newest_mtime: usage.newest_mtime,
        identity,
        git: None,
        contains_git: usage.contains_git,
        foreign_mounts: usage.foreign_mounts,
        unreadable: usage.unreadable,
        group: None,
    }
}

struct ArtifactRule<'a> {
    rule: &'a Rule,
    name: OsString,
    markers: &'a [String],
}

#[derive(Default)]
struct Sink {
    items: Mutex<Vec<Item>>,
    warnings: Mutex<Vec<ScanWarning>>,
}

impl Sink {
    fn warn(&self, path: &Path, message: &str) {
        self.warnings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ScanWarning {
                path: path.to_path_buf(),
                message: message.to_owned(),
            });
    }
}

struct Walker<'a> {
    env: &'a Env,
    opts: &'a ScanOptions,
    artifacts: &'a [ArtifactRule<'a>],
    personal: &'a [&'a Rule],
    catalog: &'a Catalog,
    skip: HashSet<PathBuf>,
    sink: &'a Sink,
}

impl Walker<'_> {
    fn walk_root(&self, root: &Path) {
        if self.skip.contains(root) || self.add_bundle(root) {
            return;
        }
        match fs::symlink_metadata(root) {
            Ok(meta)
                if meta.is_dir()
                    && !util::is_dataless(&meta)
                    && !crate::personal::is_bundle(root)
                    && protect::check_walk(self.env, root).is_ok() =>
            {
                self.walk(root, meta.dev());
            }
            Ok(meta) if meta.is_dir() => self
                .sink
                .warn(root, "protected or cloud-only directory was not scanned"),
            Ok(_) => self.sink.warn(root, "not a directory"),
            Err(error) => self.sink.warn(root, &error.to_string()),
        }
    }

    fn inventory_rule(&self, category: Category) -> Option<&Rule> {
        self.catalog.rules().iter().find(|rule| {
            rule.is_inventory()
                && rule.category == category
                && self
                    .opts
                    .rules
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&rule.id))
        })
    }

    fn add_inventory(&self, candidates: &[crate::inventory::Candidate]) {
        candidates.par_iter().for_each(|candidate| {
            if let Some(rule) = self.inventory_rule(candidate.category) {
                self.add(rule, &candidate.path);
            }
        });
    }

    fn cancelled(&self) -> bool {
        self.opts.cancel.load(Ordering::Relaxed)
    }

    fn add(&self, rule: &Rule, path: &Path) {
        if self.cancelled() {
            return;
        }
        // Plans, journals and JSON output carry paths as UTF-8 strings.
        if path.to_str().is_none() {
            self.sink.warn(path, "skipped: path is not valid UTF-8");
            return;
        }
        // Protections are checked again at removal; filtering here keeps
        // refused paths out of the results entirely.
        if rule.is_inventory() {
            if !rule.matches_path(self.env, path)
                || !path.canonicalize().is_ok_and(|canonical| canonical == path)
            {
                return;
            }
        } else if protect::check_rule_static(self.env, path, rule).is_err() {
            return;
        }
        match measure_item(rule, path, &self.opts.progress, &self.opts.cancel) {
            Ok(mut item) => {
                if item.category == Category::IncompleteDownloads
                    && crate::util::now().saturating_sub(item.newest_mtime)
                        < crate::inventory::DOWNLOAD_STALE_SECONDS
                {
                    return;
                }
                // Size filtering happens before the git check so small items
                // do not each cost a process spawn.
                let minimum = if rule.is_personal_file() {
                    rule.category.personal_min_bytes()
                } else {
                    0
                };
                if item.bytes < self.opts.min_bytes.max(minimum) {
                    return;
                }
                if item.artifact || rule.is_personal_file() {
                    item.git = Some(git::tracked_status(path));
                }
                if rule.is_personal_file() && item.git == Some(GitStatus::Tracked) {
                    return;
                }
                if item.unreadable > 0 {
                    self.sink.warn(
                        path,
                        &format!("{} entries could not be read", item.unreadable),
                    );
                }
                self.sink
                    .items
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(item);
            }
            Err(e) => self.sink.warn(path, &e.to_string()),
        }
    }

    fn add_bundle(&self, path: &Path) -> bool {
        let Some(category) = crate::inventory::bundle_category(self.env, path) else {
            return false;
        };
        if !fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir() && !util::is_dataless(&meta))
        {
            return false;
        }
        if let Some(rule) = self.inventory_rule(category) {
            self.add(rule, path);
        }
        true
    }

    fn add_file(&self, path: &Path, dev: u64) {
        let category = crate::personal::category(path);
        let Some(rule) = self.personal.iter().find(|r| r.category == category) else {
            return;
        };
        if !rule.matches_path(self.env, path) {
            return;
        }
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        if !meta.is_file()
            || meta.dev() != dev
            || util::is_dataless(&meta)
            || meta.blocks() * 512 < category.personal_min_bytes().max(self.opts.min_bytes)
        {
            return;
        }
        self.add(rule, path);
    }

    fn walk(&self, dir: &Path, dev: u64) {
        if self.cancelled() {
            return;
        }
        self.opts.progress.dirs.fetch_add(1, Ordering::Relaxed);
        let entries = match fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                // Unreadable directories are expected (macOS privacy
                // controls, other users' files): report, do not fail.
                self.sink.warn(dir, &format!("not scanned: {e}"));
                return;
            }
        };
        let mut names = Vec::new();
        let mut subdirs = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            // `file_type` does not follow symlinks, so links are never walked.
            match entry.file_type() {
                Ok(t) if t.is_dir() => subdirs.push(name.clone()),
                Ok(t) if t.is_file() && !self.personal.is_empty() => {
                    self.add_file(&entry.path(), dev);
                }
                _ => {}
            }
            names.push(name);
        }

        subdirs.into_par_iter().for_each(|name| {
            let path = dir.join(&name);
            if self.skip.contains(&path) {
                return;
            }
            if self.add_bundle(&path) {
                return;
            }
            if name == ".git"
                || crate::personal::is_bundle(&path)
                || protect::check_walk(self.env, &path).is_err()
            {
                return;
            }
            let matched = self.artifacts.iter().find(|a| {
                a.name == name
                    && (a.markers.is_empty()
                        || markers_present(a.markers, names.iter().map(OsString::as_os_str)))
            });
            if let Some(a) = matched {
                if self
                    .opts
                    .rules
                    .as_ref()
                    .is_none_or(|ids| ids.contains(&a.rule.id))
                {
                    self.add(a.rule, &path);
                }
                return;
            }
            // Stay on one device, and never list cloud-only directories.
            if fs::symlink_metadata(&path).is_ok_and(|m| m.dev() == dev && !util::is_dataless(&m)) {
                self.walk(&path, dev);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::Platform;
    use std::os::unix::fs::symlink;

    #[test]
    fn a_recreated_directory_is_not_the_same_even_with_the_inode_reused() {
        let then = Identity {
            dev: 1,
            ino: 42,
            mtime: 1_000,
            created_ns: Some(1_000_000_000_123),
            kind: Some(ObjectKind::Directory),
        };
        // ext4 often hands a deleted directory's inode to the next one
        // created, within the same second.
        let reused = Identity {
            created_ns: Some(1_000_000_000_456),
            ..then
        };
        assert!(!then.same_as(&reused, 2));
        assert!(then.same_as(&then, 2));
        assert!(
            then.same_as(
                &Identity {
                    mtime: 1_002,
                    ..then
                },
                2
            ),
            "contents may change a little"
        );
        assert!(!then.same_as(&Identity { ino: 43, ..then }, 2));
        let without = Identity {
            created_ns: None,
            ..then
        };
        assert!(
            !without.same_as(&then, 2),
            "a plan that omits it is not trusted where it is recorded"
        );
        assert!(without.same_as(&without, 2), "file systems without it");
    }

    #[test]
    fn object_kind_blocks_reused_directory_inodes_and_old_plans() {
        let directory = Identity {
            dev: 1,
            ino: 42,
            mtime: 1000,
            created_ns: Some(1_000_000_000),
            kind: Some(ObjectKind::Directory),
        };
        for kind in [
            Some(ObjectKind::RegularFile),
            Some(ObjectKind::Symlink),
            None,
        ] {
            let replacement = Identity { kind, ..directory };
            assert!(!directory.same_object(&replacement));
            assert!(!directory.same_as(&replacement, 2));
            assert!(!replacement.same_object(&directory));
        }
    }

    #[test]
    fn identities_record_creation_time_here() {
        // APFS and ext4 (statx) both record it, and CI runs on both; skip
        // where the temporary directory's file system does not.
        let dir = tempfile::tempdir().unwrap();
        if fs::metadata(dir.path()).unwrap().created().is_ok() {
            assert!(Identity::of(dir.path()).unwrap().created_ns.is_some());
        }
    }

    fn setup() -> (tempfile::TempDir, Env, Catalog) {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        let catalog = Catalog::new(Platform::current(), &[]);
        (dir, env, catalog)
    }

    #[test]
    fn swiftpm_checkouts_do_not_protect_the_build_folder() {
        let (dir, env, catalog) = setup();
        let project = dir.path().join("app");
        write(&project.join("Package.swift"), 10);
        write(&project.join(".build/debug/app"), 5000);
        // SwiftPM's own clone of a dependency.
        write(
            &project.join(".build/checkouts/swift-collections/.git/HEAD"),
            10,
        );
        let report = scan(&env, &catalog, &ScanOptions::default());
        let item = report
            .items
            .iter()
            .find(|i| i.rule_id == "swiftpm-build")
            .expect("the build folder is found");
        assert!(
            !item.contains_git,
            "managed clones are not nested repositories"
        );
        assert_eq!(
            item.risk,
            Risk::Redownloadable,
            "checkouts are fetched again"
        );
        let config = crate::Config::default();
        let decisions = crate::config::Decisions::default();
        let policy = crate::policy::Policy::new(&env, &config, &decisions).unwrap();
        assert_eq!(
            policy.decide(item, crate::util::now() + 7 * 86_400).action,
            crate::config::Action::Ask,
            "a human decides; nothing is removed automatically"
        );

        // A repository the user put there is still respected.
        write(&project.join(".build/mine/.git/HEAD"), 10);
        let report = scan(&env, &catalog, &ScanOptions::default());
        let item = report
            .items
            .iter()
            .find(|i| i.rule_id == "swiftpm-build")
            .unwrap();
        assert!(item.contains_git);
    }

    fn write(path: &Path, bytes: usize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, vec![7u8; bytes]).unwrap();
    }

    fn rule_ids(report: &ScanReport) -> Vec<(&str, String)> {
        report
            .items
            .iter()
            .map(|i| {
                (
                    i.rule_id.as_str(),
                    i.path
                        .strip_prefix(&report.roots[0])
                        .unwrap()
                        .display()
                        .to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn finds_artifacts_with_markers_only() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("code/app/package.json"), 10);
        write(&env.home.join("code/app/node_modules/x/index.js"), 50_000);
        write(&env.home.join("code/rs/Cargo.toml"), 10);
        write(&env.home.join("code/rs/target/debug/bin"), 50_000);
        write(&env.home.join("code/notrust/target/file"), 50_000);
        let report = scan(&env, &catalog, &ScanOptions::default());
        let mut found = rule_ids(&report);
        found.sort();
        assert_eq!(
            found,
            vec![
                ("cargo-target", "code/rs/target".to_owned()),
                ("node-modules", "code/app/node_modules".to_owned()),
            ]
        );
        assert!(report.items.iter().all(|i| i.bytes >= 50_000 && i.artifact));
        assert!(
            report
                .items
                .iter()
                .all(|i| i.git == Some(GitStatus::Untracked))
        );
    }

    #[test]
    fn does_not_descend_into_matched_artifacts() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("app/package.json"), 10);
        write(&env.home.join("app/node_modules/dep/package.json"), 10);
        write(
            &env.home
                .join("app/node_modules/dep/node_modules/inner/a.js"),
            10,
        );
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert_eq!(report.items.len(), 1);
    }

    #[test]
    fn finds_known_cache_paths() {
        let (_d, env, catalog) = setup();
        let (rule, rel) = catalog
            .known_paths()
            .find(|(r, _)| r.id == "npm-cache")
            .unwrap();
        write(&env.expand(rel).join("index-v5/aa"), 4096);
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].rule_id, rule.id);
        assert!(!report.items[0].artifact);
        assert_eq!(report.items[0].git, None);
    }

    #[test]
    fn known_path_that_is_a_symlink_is_ignored() {
        let (_d, env, catalog) = setup();
        let elsewhere = env.home.join("elsewhere");
        write(&elsewhere.join("big"), 10_000);
        fs::create_dir_all(env.home.join(".npm")).unwrap();
        symlink(&elsewhere, env.home.join(".npm/_cacache")).unwrap();
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert!(report.items.is_empty(), "{:?}", report.items);
    }

    #[test]
    fn does_not_walk_through_symlinked_directories() {
        let (_d, env, catalog) = setup();
        let outside = tempfile::tempdir().unwrap();
        write(&outside.path().join("p/package.json"), 1);
        write(&outside.path().join("p/node_modules/a"), 1);
        symlink(outside.path(), env.home.join("linked")).unwrap();
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert_eq!(report.items, []);
    }

    #[test]
    fn filters_by_rule_and_size() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("a/package.json"), 1);
        write(&env.home.join("a/node_modules/x"), 100_000);
        write(&env.home.join("b/Cargo.toml"), 1);
        write(&env.home.join("b/target/x"), 1);
        let opts = ScanOptions {
            min_bytes: 50_000,
            ..ScanOptions::default()
        };
        assert_eq!(scan(&env, &catalog, &opts).items.len(), 1);
        let opts = ScanOptions {
            rules: Some(HashSet::from(["cargo-target".to_owned()])),
            ..ScanOptions::default()
        };
        let report = scan(&env, &catalog, &opts);
        assert_eq!(report.items.len(), 1);
        assert_eq!(report.items[0].rule_id, "cargo-target");
    }

    #[test]
    fn skips_protected_and_library_subtrees() {
        let (_d, env, catalog) = setup();
        write(&env.home.join(".ssh/proj/package.json"), 1);
        write(&env.home.join(".ssh/proj/node_modules/a"), 1);
        write(&env.home.join("Library/Foo/package.json"), 1);
        write(&env.home.join("Library/Foo/node_modules/a"), 1);
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert!(report.items.is_empty(), "{:?}", report.items);
    }

    #[test]
    fn media_folders_are_included_by_default() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("Movies/edit/package.json"), 1);
        write(&env.home.join("Movies/edit/node_modules/a"), 1);
        assert_eq!(scan(&env, &catalog, &ScanOptions::default()).items.len(), 1);
        let opts = ScanOptions {
            roots: vec![env.home.join("Movies")],
            ..ScanOptions::default()
        };
        assert_eq!(scan(&env, &catalog, &opts).items.len(), 1);
    }

    #[test]
    fn small_items_are_dropped_before_git_runs() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("a/package.json"), 1);
        write(&env.home.join("a/node_modules/x"), 100);
        let opts = ScanOptions {
            min_bytes: 1 << 30,
            ..ScanOptions::default()
        };
        assert_eq!(scan(&env, &catalog, &opts).items, []);
    }

    #[test]
    fn artifacts_inside_documents_are_found() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("Documents/site/package.json"), 1);
        write(&env.home.join("Documents/site/node_modules/a"), 1);
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert_eq!(report.items.len(), 1);
    }

    #[test]
    fn missing_root_is_a_warning() {
        let (_d, env, catalog) = setup();
        let opts = ScanOptions {
            roots: vec![env.home.join("nope")],
            ..ScanOptions::default()
        };
        let report = scan(&env, &catalog, &opts);
        assert_eq!(report.items, []);
        assert_eq!(report.warnings.len(), 1);
    }

    #[test]
    fn item_ids_are_stable_and_distinct() {
        let a = item_id(Path::new("/x/node_modules"), "node-modules");
        assert_eq!(a, item_id(Path::new("/x/node_modules"), "node-modules"));
        assert_ne!(a, item_id(Path::new("/y/node_modules"), "node-modules"));
        assert_eq!(a.len(), 16);
    }

    #[test]
    fn overlapping_roots_do_not_duplicate_items() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("code/a/package.json"), 1);
        write(&env.home.join("code/a/node_modules/x"), 1);
        let opts = ScanOptions {
            roots: vec![env.home.clone(), env.home.join("code")],
            ..ScanOptions::default()
        };
        let report = scan(&env, &catalog, &opts);
        assert_eq!(report.roots, vec![env.home.clone()]);
        assert_eq!(report.items.len(), 1);
    }

    #[test]
    fn unreadable_directories_are_reported() {
        use std::os::unix::fs::PermissionsExt;
        let (_d, env, catalog) = setup();
        let locked = env.home.join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let report = scan(&env, &catalog, &ScanOptions::default());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        if fs::metadata(&env.home).unwrap().uid() != 0 {
            assert!(
                report.warnings.iter().any(|w| w.path == locked),
                "{:?}",
                report.warnings
            );
        }
    }

    #[test]
    fn progress_counters_advance() {
        let (_d, env, catalog) = setup();
        write(&env.home.join("a/package.json"), 1);
        write(&env.home.join("a/node_modules/x"), 10);
        let opts = ScanOptions::default();
        scan(&env, &catalog, &opts);
        assert!(opts.progress.files.load(Ordering::Relaxed) >= 1);
        assert!(opts.progress.dirs.load(Ordering::Relaxed) >= 2);
    }

    #[test]
    fn general_files_are_classified_without_overlapping_cleanup_directories() {
        let (_d, env, catalog) = setup();
        let examples = [
            ("Movies/movie.mp4", Category::Videos),
            ("Pictures/photo.heic", Category::Images),
            ("Music/song.flac", Category::Audio),
            ("Downloads/app.dmg", Category::Installers),
            ("Downloads/app.apk", Category::Installers),
            ("Downloads/backup.zip", Category::Archives),
            ("Documents/report.pdf", Category::Documents),
            ("Desktop/system.iso", Category::DiskImages),
            ("Downloads/large.data", Category::OtherLargeFiles),
        ];
        for (name, category) in examples {
            write(
                &env.home.join(name),
                usize::try_from(category.personal_min_bytes()).unwrap(),
            );
        }
        write(&env.home.join("Downloads/tiny.zip"), 1);
        write(&env.home.join("Downloads/not-large.data"), 10 * 1024 * 1024);
        write(&env.home.join("site/package.json"), 1);
        write(
            &env.home.join("site/node_modules/video.mp4"),
            10 * 1024 * 1024,
        );
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert_eq!(report.items.len(), examples.len() + 1, "{:?}", report.items);
        for (name, category) in examples {
            let item = report
                .items
                .iter()
                .find(|i| i.path == env.home.join(name))
                .unwrap();
            assert_eq!(item.category, category);
            assert_eq!(item.risk, Risk::Review);
            assert_eq!(item.files, 1);
            assert!(!item.artifact);
            assert_eq!(item.git, Some(GitStatus::Untracked));
        }
        let options = ScanOptions {
            rules: Some(HashSet::from(["personal-videos".to_owned()])),
            ..ScanOptions::default()
        };
        let filtered = scan(&env, &catalog, &options);
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].path, env.home.join("Movies/movie.mp4"));
        let options = ScanOptions {
            roots: vec![env.home.join("Downloads")],
            min_bytes: 50 * 1024 * 1024,
            ..ScanOptions::default()
        };
        let filtered = scan(&env, &catalog, &options);
        assert_eq!(filtered.items.len(), 1);
        assert_eq!(filtered.items[0].category, Category::OtherLargeFiles);
    }

    #[test]
    fn general_files_skip_hidden_data_and_links_and_report_protected_bundles_whole() {
        let (_d, env, catalog) = setup();
        let size = 10 * 1024 * 1024;
        for name in [
            ".ssh/key.zip",
            "Library/CloudStorage/provider/file.zip",
            "Pictures/Photos.photoslibrary/original.heic",
            "Downloads/App.app/video.mp4",
            "Downloads/.hidden.zip",
            ".hidden/video.mp4",
            "Library/other.zip",
            "Documents/Report.pages/preview.jpg",
        ] {
            write(&env.home.join(name), size);
        }
        let outside = tempfile::tempdir().unwrap();
        write(&outside.path().join("outside.zip"), size);
        fs::create_dir_all(env.home.join("Downloads")).unwrap();
        symlink(
            outside.path().join("outside.zip"),
            env.home.join("Downloads/linked.zip"),
        )
        .unwrap();
        let report = scan(&env, &catalog, &ScanOptions::default());
        assert_eq!(report.items.len(), 2, "{:?}", report.items);
        assert!(report.items.iter().all(|item| item.risk == Risk::Protected
            && matches!(
                item.category,
                Category::Applications | Category::PhotoLibraries
            )));
    }

    #[test]
    fn scanner_finds_every_builtin_rule_fixture() {
        let (_d, env, catalog) = setup();
        let mut expected = HashSet::new();
        for rule in catalog.rules() {
            match &rule.matcher {
                crate::rules::Matcher::KnownPath { path } => {
                    write(&env.expand(path).join("f"), 1);
                }
                crate::rules::Matcher::ProjectArtifact { dir_name, markers } => {
                    let project = env.home.join("projects").join(&rule.id);
                    if let Some(marker) = markers.first() {
                        write(&project.join(marker.replace('*', "main")), 1);
                    }
                    write(&project.join(dir_name).join("f"), 1);
                }
                // Covered by personal-file and managed-data fixtures.
                crate::rules::Matcher::PersonalFiles {} | crate::rules::Matcher::Inventory {} => {
                    continue;
                }
            }
            expected.insert(rule.id.clone());
        }
        let report = scan(&env, &catalog, &ScanOptions::default());
        let found: HashSet<String> = report.items.iter().map(|i| i.rule_id.clone()).collect();
        let missing: Vec<_> = expected.difference(&found).collect();
        assert_eq!(missing, Vec::<&String>::new());
    }
}
