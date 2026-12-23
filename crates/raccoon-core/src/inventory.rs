//! Read-only discovery of app-managed data. These rules never authorize removal.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use crate::app_record::Record;
use crate::env::{Env, Platform};
use crate::rules::Category;
use crate::scan::ScanWarning;

pub const DOWNLOAD_STALE_SECONDS: i64 = 7 * 86_400;

pub fn guidance(category: Category) -> &'static str {
    match category {
        Category::Applications => {
            "Read-only: uninstall applications through the OS or their uninstaller"
        }
        Category::Games => {
            "Read-only: manage installed games and downloads through the game launcher"
        }
        Category::OfflineContent => {
            "Read-only: manage offline downloads through the owning app or review them in the file manager"
        }
        Category::PhoneBackups => {
            "Read-only: manage device backups through Finder or the device backup app"
        }
        Category::PhotoLibraries => {
            "Read-only: manage this library through Photos; do not remove its internal files"
        }
        Category::VirtualMachines => {
            "Read-only: shut down and manage virtual machines through their virtualization app"
        }
        Category::AppLeftovers => {
            "Read-only: exact bundle-ID data from a recorded app whose bundle is missing; another installation may still use it"
        }
        Category::Logs => {
            "Read-only: application log folders; review the named app's diagnostics in Console or its log settings"
        }
        Category::IncompleteDownloads => {
            "Read-only: unfinished download bundle; finish or cancel it through the browser"
        }
        _ => "Read-only: protected application data",
    }
}

impl Category {
    pub fn is_managed(self) -> bool {
        matches!(
            self,
            Self::Games
                | Self::OfflineContent
                | Self::Applications
                | Self::PhoneBackups
                | Self::PhotoLibraries
                | Self::VirtualMachines
                | Self::AppLeftovers
        )
    }
}

#[derive(Debug)]
pub struct Candidate {
    pub category: Category,
    pub path: PathBuf,
}

#[derive(Debug, Default)]
pub struct Discovery {
    pub candidates: Vec<Candidate>,
    pub warnings: Vec<ScanWarning>,
}

#[derive(Debug)]
struct Source {
    category: Category,
    path: PathBuf,
    children: bool,
    system: bool,
}

fn real_home(env: &Env) -> bool {
    !env.isolated
        && std::env::var_os("HOME").is_some_and(|home| {
            Path::new(&home)
                .canonicalize()
                .is_ok_and(|path| path == env.home)
        })
}

fn sources(env: &Env, include_system: bool) -> Vec<Source> {
    use Category as C;
    let mut sources: Vec<Source> = [
        (C::Applications, "Applications", true),
        (C::OfflineContent, "Podcasts", false),
        (C::OfflineContent, "Audiobooks", false),
        (C::OfflineContent, "Music/Podcasts", false),
        (C::OfflineContent, "Music/Audiobooks", false),
        (C::OfflineContent, "Music/Music/Media", false),
        (C::OfflineContent, "Music/iTunes/iTunes Media", false),
        (C::OfflineContent, "Downloads/Offline", false),
        (C::OfflineContent, "Downloads/Podcasts", false),
        (C::OfflineContent, "Movies/Offline", false),
        (C::OfflineContent, "Videos/Offline", false),
        (C::VirtualMachines, "VirtualBox VMs", true),
        (C::VirtualMachines, "Parallels", true),
        (C::VirtualMachines, "Virtual Machines", true),
        (C::VirtualMachines, "Virtual Machines.localized", true),
        (C::VirtualMachines, "Documents/Virtual Machines", true),
    ]
    .into_iter()
    .map(|(category, path, children)| Source {
        category,
        path: env.home.join(path),
        children,
        system: false,
    })
    .collect();
    let paths: &[(Category, &str, bool)] = match env.platform {
        Platform::Macos => &[
            (
                C::PhoneBackups,
                "Library/Application Support/MobileSync/Backup",
                true,
            ),
            (
                C::Games,
                "Library/Application Support/Steam/steamapps/common",
                true,
            ),
            (
                C::Games,
                "Library/Application Support/Steam/steamapps/downloading",
                true,
            ),
            (C::Logs, "Library/Logs", true),
        ],
        Platform::Linux => &[
            (C::Games, ".local/share/Steam/steamapps/common", true),
            (C::Games, ".local/share/Steam/steamapps/downloading", true),
            (C::Games, ".steam/steam/steamapps/common", true),
            (
                C::Games,
                ".var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/common",
                true,
            ),
            (C::Games, "Games", true),
            (C::Logs, ".local/state/log", true),
            (C::VirtualMachines, ".local/share/gnome-boxes/images", true),
            (C::VirtualMachines, ".local/share/libvirt/images", true),
        ],
    };
    sources.extend(paths.iter().map(|&(category, path, children)| Source {
        category,
        path: env.home.join(path),
        children,
        system: false,
    }));
    if include_system && real_home(env) {
        sources.push(Source {
            category: C::Applications,
            path: PathBuf::from(if env.platform == Platform::Macos {
                "/Applications"
            } else {
                "/opt"
            }),
            children: true,
            system: true,
        });
    }
    sources
}

fn source_member(env: &Env, source: &Source, path: &Path) -> bool {
    let contained = if source.children {
        path.parent() == Some(&source.path)
    } else {
        path == source.path
    };
    contained
        && (source.category != Category::Applications
            || env.platform != Platform::Macos
            || crate::app_record::app_path(path))
}

/// Bundles are counted whole, never as individually disposable internal files.
pub fn bundle_category(env: &Env, path: &Path) -> Option<Category> {
    if !crate::personal::in_scope(env, path) {
        return None;
    }
    match path.extension()?.to_str()?.to_ascii_lowercase().as_str() {
        "app" => Some(Category::Applications),
        "photoslibrary" | "photolibrary" => Some(Category::PhotoLibraries),
        "pvm" | "vmwarevm" | "utm" => Some(Category::VirtualMachines),
        "download" => Some(Category::IncompleteDownloads),
        _ => None,
    }
}

fn records(env: &Env, warnings: &mut Vec<ScanWarning>) -> Vec<Record> {
    let directory = env.state_dir.join("app-records");
    let entries = match fs::read_dir(&directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        Err(error) => {
            warnings.push(ScanWarning {
                path: directory,
                message: error.to_string(),
            });
            return Vec::new();
        }
    };
    entries
        .filter_map(|entry| {
            let entry = entry.ok()?;
            if entry.path().extension().is_none_or(|ext| ext != "json") {
                return None;
            }
            match Record::load(&entry.path()) {
                Ok(record) => Some(record),
                Err(error) => {
                    warnings.push(ScanWarning {
                        path: entry.path(),
                        message: format!("app ownership record skipped: {error}"),
                    });
                    None
                }
            }
        })
        .collect()
}

fn leftover_paths(env: &Env, warnings: &mut Vec<ScanWarning>) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for record in records(env, warnings) {
        let Some(name) = record.bundle.file_name() else {
            continue;
        };
        let mut installed = vec![
            record.bundle.clone(),
            env.home.join("Applications").join(name),
        ];
        if real_home(env) {
            installed.push(PathBuf::from("/Applications").join(name));
        }
        // An unreadable location is not evidence that an app was uninstalled.
        let missing = installed.iter().all(|path| {
            fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
        });
        if missing {
            for root in ["Library/Caches", "Library/Logs"] {
                paths.push(env.home.join(root).join(&record.identifier));
            }
        }
    }
    paths
}

pub fn matches(env: &Env, category: Category, path: &Path) -> bool {
    bundle_category(env, path) == Some(category)
        || sources(env, true)
            .iter()
            .any(|source| source.category == category && source_member(env, source, path))
        || category == Category::AppLeftovers
            && leftover_paths(env, &mut Vec::new()).contains(&path.to_path_buf())
}

fn eligible(path: &Path) -> bool {
    path.to_str().is_some()
        && fs::symlink_metadata(path)
            .is_ok_and(|meta| (meta.is_file() || meta.is_dir()) && !crate::util::is_dataless(&meta))
        && path.canonicalize().is_ok_and(|canonical| canonical == path)
}

fn source_available(path: &Path, warnings: &mut Vec<ScanWarning>) -> bool {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => {
            warnings.push(ScanWarning {
                path: path.to_path_buf(),
                message: format!("not inventoried: {error}"),
            });
            return false;
        }
        Ok(metadata) if crate::util::is_dataless(&metadata) => {
            warnings.push(ScanWarning {
                path: path.to_path_buf(),
                message: "cloud-only data was not inventoried".to_owned(),
            });
            return false;
        }
        _ => {}
    }
    eligible(path)
}

pub fn discover(
    env: &Env,
    roots: &[PathBuf],
    include_system: bool,
    cancel: &AtomicBool,
) -> Discovery {
    let mut result = Discovery::default();
    let in_roots = |path: &Path| roots.iter().any(|root| path.starts_with(root));
    for path in leftover_paths(env, &mut result.warnings) {
        if in_roots(&path) && eligible(&path) {
            result.candidates.push(Candidate {
                category: Category::AppLeftovers,
                path,
            });
        }
    }
    for source in sources(env, true) {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let default_system = source.system && include_system;
        if !default_system
            && !roots
                .iter()
                .any(|root| source.path.starts_with(root) || root.starts_with(&source.path))
        {
            continue;
        }
        if !source_available(&source.path, &mut result.warnings) {
            continue;
        }
        if !source.children {
            if in_roots(&source.path) {
                result.candidates.push(Candidate {
                    category: source.category,
                    path: source.path,
                });
            }
            continue;
        }
        match fs::read_dir(&source.path) {
            Ok(entries) => {
                for entry in entries {
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    match entry {
                        Ok(entry)
                            if (default_system || in_roots(&entry.path()))
                                && source_member(env, &source, &entry.path())
                                && eligible(&entry.path()) =>
                        {
                            result.candidates.push(Candidate {
                                category: source.category,
                                path: entry.path(),
                            });
                        }
                        Err(error) => result.warnings.push(ScanWarning {
                            path: source.path.clone(),
                            message: error.to_string(),
                        }),
                        _ => {}
                    }
                }
            }
            Err(error) => result.warnings.push(ScanWarning {
                path: source.path,
                message: error.to_string(),
            }),
        }
    }
    result.candidates.sort_by_key(|candidate| {
        (
            candidate.path.components().count(),
            candidate.category != Category::AppLeftovers,
        )
    });
    let mut kept: Vec<Candidate> = Vec::new();
    for candidate in result.candidates {
        if !kept
            .iter()
            .any(|other| candidate.path.starts_with(&other.path))
        {
            kept.push(candidate);
        }
    }
    result.candidates = kept;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Action, PathOverride};
    use crate::exec::Actor;
    use crate::journal::OutcomeKind;
    use crate::plan::{Plan, Selection};
    use crate::rules::Risk;
    use crate::scan::ScanOptions;
    use crate::{Session, util};

    fn session() -> (tempfile::TempDir, Session) {
        let dir = tempfile::tempdir().unwrap();
        let mut env = Env::with_home(dir.path()).unwrap();
        env.isolated = true;
        env.platform = Platform::Macos;
        (dir, Session::load(env).unwrap())
    }

    fn write(session: &Session, relative: &str, bytes: usize) -> PathBuf {
        let path = session.env.home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, vec![42; bytes]).unwrap();
        path
    }

    fn age(path: &Path) {
        if path.is_dir() {
            for entry in fs::read_dir(path).unwrap() {
                age(&entry.unwrap().path());
            }
        }
        let time = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(u64::try_from(util::now() - 8 * 86_400).unwrap());
        fs::File::open(path).unwrap().set_modified(time).unwrap();
    }

    #[test]
    fn managed_categories_report_whole_units_and_cannot_enter_removal_plans() {
        let (_dir, mut session) = session();
        let fixtures = [
            (
                "Applications/Test.app/Contents/MacOS/Test",
                "Applications/Test.app",
                Category::Applications,
            ),
            (
                "Pictures/Photos.photoslibrary/originals/photo.jpg",
                "Pictures/Photos.photoslibrary",
                Category::PhotoLibraries,
            ),
            (
                "Documents/Test.vmwarevm/disk.vmdk",
                "Documents/Test.vmwarevm",
                Category::VirtualMachines,
            ),
            (
                "VirtualBox VMs/Linux/disk.vdi",
                "VirtualBox VMs/Linux",
                Category::VirtualMachines,
            ),
            (
                "Podcasts/show/episode.mp3",
                "Podcasts",
                Category::OfflineContent,
            ),
            (
                "Library/Application Support/Steam/steamapps/common/TestGame/data.pak",
                "Library/Application Support/Steam/steamapps/common/TestGame",
                Category::Games,
            ),
            (
                "Library/Application Support/MobileSync/Backup/device/Manifest.db",
                "Library/Application Support/MobileSync/Backup/device",
                Category::PhoneBackups,
            ),
            (
                "Library/Logs/com.example.App/report.log",
                "Library/Logs/com.example.App",
                Category::Logs,
            ),
            (
                "Downloads/setup.download/payload",
                "Downloads/setup.download",
                Category::IncompleteDownloads,
            ),
        ];
        for (file, root, _) in fixtures {
            write(&session, file, 1024 * 1024);
            age(&session.env.home.join(root));
        }
        session.config.policy.paths.push(PathOverride {
            glob: "**".to_owned(),
            action: Action::Auto,
        });
        let report = session.scan(&ScanOptions::default());
        assert_eq!(report.items.len(), fixtures.len(), "{:?}", report.items);
        for (_, root, category) in fixtures {
            let item = report
                .items
                .iter()
                .find(|item| item.path == session.env.home.join(root))
                .unwrap();
            assert_eq!(item.category, category);
            assert_eq!(item.risk, Risk::Protected);
            assert_eq!(
                session.policy().unwrap().decide(item, util::now()).action,
                Action::Never
            );
        }
        let plan = Plan::build(
            &session.env,
            &session.config,
            &session.policy().unwrap(),
            &report.items,
            &Selection::All,
            util::now(),
        )
        .unwrap();
        assert_eq!(plan.items, []);
        let root = session.env.home.join("Pictures/Photos.photoslibrary");
        let explicit = session.scan(&ScanOptions {
            roots: vec![root.clone()],
            ..ScanOptions::default()
        });
        assert_eq!(explicit.items.len(), 1);
        assert_eq!(explicit.items[0].path, root);
        assert!(
            report
                .items
                .iter()
                .all(|item| item.path.starts_with(&session.env.home))
        );
    }

    #[test]
    fn recorded_leftovers_are_exact_and_lose_the_label_when_the_app_returns() {
        let (_dir, session) = session();
        let bundle = session.env.home.join("Applications/Removed.app");
        let record = Record {
            version: 1,
            bundle: bundle.clone(),
            identifier: "com.example.Removed".to_owned(),
            recorded_at: util::now(),
        };
        record.save_to_state(&session.env).unwrap();
        write(&session, "Library/Caches/com.example.Removed/data", 1);
        write(&session, "Library/Logs/com.example.Removed/report.log", 1);
        write(&session, "Library/Caches/com.example.Unknown/data", 1);
        let report = session.scan(&ScanOptions::default());
        assert_eq!(report.items.len(), 2, "{:?}", report.items);
        assert!(report.items.iter().all(|item| item.category == Category::AppLeftovers && item.risk == Risk::Protected));
        fs::create_dir_all(&bundle).unwrap();
        let report = session.scan(&ScanOptions::default());
        assert!(
            !report
                .items
                .iter()
                .any(|item| item.category == Category::AppLeftovers)
        );
    }

    #[test]
    fn backups_logs_and_stale_downloads_are_reviewable_but_active_downloads_are_not() {
        let (_dir, session) = session();
        write(&session, "Documents/report.bak", 1024 * 1024);
        write(&session, "Documents/debug.log", 1024 * 1024);
        let stale = write(&session, "Downloads/stale.part", 1024 * 1024);
        age(&stale);
        let active = write(&session, "Downloads/active.crdownload", 1024 * 1024);
        write(
            &session,
            "Downloads/active.download/do-not-list.bak",
            1024 * 1024,
        );
        let report = session.scan(&ScanOptions::default());
        assert_eq!(report.items.len(), 3, "{:?}", report.items);
        for category in [
            Category::Backups,
            Category::Logs,
            Category::IncompleteDownloads,
        ] {
            let item = report
                .items
                .iter()
                .find(|item| item.category == category)
                .unwrap();
            assert_eq!(
                session.policy().unwrap().decide(item, util::now()).action,
                Action::Ask
            );
            assert_eq!(
                session.config.remove_mode_for(item),
                crate::config::RemoveMode::Trash
            );
        }
        let rule = session
            .catalog
            .get("personal-incomplete-downloads")
            .unwrap();
        let fresh = crate::scan::inspect(rule, &active, &AtomicBool::new(false)).unwrap();
        assert_eq!(
            session.policy().unwrap().decide(&fresh, util::now()).action,
            Action::Never
        );
    }

    #[test]
    fn forged_inventory_metadata_cannot_turn_a_report_into_a_removal() {
        let (_dir, session) = session();
        let file = write(&session, "Applications/Test.app/data", 1);
        let report = session.scan(&ScanOptions::default());
        let mut forged = report.items[0].clone();
        forged.category = Category::Other;
        forged.risk = Risk::Regenerable;
        let plan = Plan::build(
            &session.env,
            &session.config,
            &session.policy().unwrap(),
            &[forged],
            &Selection::All,
            util::now() + 7 * 86_400,
        )
        .unwrap();
        assert_eq!(plan.items.len(), 1);
        let applied = session
            .apply(&plan, &Actor::Human, false, util::now() + 7 * 86_400)
            .unwrap();
        assert_eq!(applied.count(OutcomeKind::Refused), 1);
        assert!(file.exists());
    }

    #[test]
    fn linux_game_and_vm_paths_are_discovered_without_following_aliases() {
        use std::os::unix::fs::symlink;
        let (_dir, mut session) = session();
        session.env.platform = Platform::Linux;
        session.catalog = crate::rules::Catalog::new(Platform::Linux, &[]);
        write(
            &session,
            ".local/share/Steam/steamapps/common/TestGame/data.pak",
            1,
        );
        write(&session, ".local/share/gnome-boxes/images/Test.qcow2", 1);
        fs::create_dir_all(session.env.home.join(".steam")).unwrap();
        symlink(
            session.env.home.join(".local/share/Steam"),
            session.env.home.join(".steam/steam"),
        )
        .unwrap();
        let report = session.scan(&ScanOptions::default());
        assert_eq!(report.items.len(), 2, "{:?}", report.items);
        assert!(
            report
                .items
                .iter()
                .any(|item| item.category == Category::Games)
        );
        assert!(
            report
                .items
                .iter()
                .any(|item| item.category == Category::VirtualMachines)
        );
    }
}
