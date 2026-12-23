//! Rule catalog: what raccoon knows how to clean and how risky it is.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::env::{Env, Platform};

/// How much a user stands to lose when an item is removed. Ordered from least
/// to most risky.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Risk {
    /// Rebuilt automatically by the owning tool.
    Regenerable,
    /// Needs a network fetch or a long rebuild to come back.
    Redownloadable,
    /// May contain user data; a human has to look at it.
    Review,
    /// Must never be removed.
    Protected,
}

impl Risk {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Regenerable => "regenerable",
            Self::Redownloadable => "redownloadable",
            Self::Review => "review",
            Self::Protected => "protected",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Javascript,
    Rust,
    Jvm,
    Python,
    Apple,
    Go,
    Dart,
    Elixir,
    Haskell,
    Native,
    Infra,
    Ide,
    AiModels,
    PackageManager,
    Browser,
    Videos,
    Images,
    Audio,
    Installers,
    Archives,
    Documents,
    DiskImages,
    OtherLargeFiles,
    Backups,
    IncompleteDownloads,
    Logs,
    Games,
    GameCaches,
    AppLeftovers,
    OfflineContent,
    Applications,
    PhoneBackups,
    PhotoLibraries,
    VirtualMachines,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum Matcher {
    /// App-managed data: measured and explained, never removed by Raccoon.
    Inventory {},
    /// Visible regular files inside home, classified by extension. Always
    /// review-risk, regardless of a custom rule's configured risk.
    PersonalFiles {},
    /// A fixed directory relative to the home directory.
    KnownPath { path: String },
    /// A directory with this name whose parent contains one of `markers`.
    /// Markers are file names, or `*.ext` suffix patterns. No markers means the
    /// name alone identifies the artifact.
    ProjectArtifact {
        dir_name: String,
        markers: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub category: Category,
    pub risk: Risk,
    pub description: String,
    pub platforms: Vec<Platform>,
    pub matcher: Matcher,
    /// Names of directories whose direct children are git clones the tool
    /// itself manages: `checkouts` for the Swift package manager, at any
    /// depth in `.build` (`checkouts`, `index-build/checkouts`, and
    /// `SourcePackages/checkouts` of a `DerivedData` folder kept there). A
    /// `.git` directory exactly at `.../<name>/<child>/.git` does not count
    /// as a nested repository. Any other `.git`, including a `.git` file
    /// there (a worktree or submodule) or a dependency's own submodules,
    /// still protects the item. Built-in rules only.
    #[serde(skip)]
    pub managed_git: &'static [&'static str],
    /// Many small items of this rule in one project are shown as one
    /// group (see `group`). Built-in rules only.
    #[serde(skip)]
    pub group: bool,
}

impl Rule {
    pub fn applies_to(&self, platform: Platform) -> bool {
        self.platforms.contains(&platform)
    }

    pub fn is_project_artifact(&self) -> bool {
        matches!(self.matcher, Matcher::ProjectArtifact { .. })
    }

    pub fn is_personal_file(&self) -> bool {
        matches!(self.matcher, Matcher::PersonalFiles {})
    }

    pub fn is_inventory(&self) -> bool {
        matches!(self.matcher, Matcher::Inventory {})
    }

    /// Checks whether `path` is something this rule produces, re-reading the
    /// parent directory for markers. Used to re-validate plans at apply time.
    pub fn matches_path(&self, env: &Env, path: &Path) -> bool {
        match &self.matcher {
            Matcher::Inventory {} => crate::inventory::matches(env, self.category, path),
            Matcher::PersonalFiles {} => {
                crate::personal::in_scope(env, path)
                    && self.category.is_personal()
                    && crate::personal::category(path) == self.category
                    // Missing paths must still match for restore. Existing
                    // directories and symlinks never match a personal rule.
                    && match std::fs::symlink_metadata(path) {
                        Ok(meta) => meta.is_file(),
                        Err(error) => error.kind() == std::io::ErrorKind::NotFound,
                    }
            }
            Matcher::KnownPath { path: rel } => env.expand(rel) == path,
            Matcher::ProjectArtifact { dir_name, markers } => {
                if path.file_name() != Some(OsStr::new(dir_name)) {
                    return false;
                }
                let Some(parent) = path.parent() else {
                    return false;
                };
                if markers.is_empty() {
                    return true;
                }
                let Ok(entries) = std::fs::read_dir(parent) else {
                    return false;
                };
                let names: Vec<_> = entries.flatten().map(|e| e.file_name()).collect();
                markers_present(markers, names.iter().map(std::ffi::OsString::as_os_str))
            }
        }
    }
}

/// Returns true when any marker is present among `siblings`.
pub fn markers_present<'a>(markers: &[String], siblings: impl Iterator<Item = &'a OsStr>) -> bool {
    let (suffixes, names): (Vec<_>, Vec<_>) = markers.iter().partition(|m| m.starts_with("*."));
    let names: HashSet<&OsStr> = names.iter().map(|n| OsStr::new(n.as_str())).collect();
    siblings.into_iter().any(|sibling| {
        names.contains(sibling)
            || suffixes.iter().any(|s| {
                sibling
                    .to_str()
                    .is_some_and(|name| name.ends_with(&s[1..]) && name.len() > s.len() - 1)
            })
    })
}

#[derive(Debug, Clone)]
pub struct Catalog {
    rules: Vec<Rule>,
}

impl Catalog {
    /// The built-in rules applicable to `platform`, followed by user rules.
    pub fn new(platform: Platform, user_rules: &[Rule]) -> Self {
        let mut rules: Vec<Rule> = builtin()
            .into_iter()
            .chain(user_rules.iter().cloned())
            .filter(|r| r.applies_to(platform))
            .collect();
        for rule in &mut rules {
            if rule.is_inventory() {
                rule.risk = Risk::Protected;
            }
            if rule.is_personal_file() {
                rule.risk = rule.risk.max(Risk::Review);
            }
        }
        // Later definitions (user rules) win over built-ins with the same id.
        let mut seen = HashSet::new();
        rules.reverse();
        rules.retain(|r| seen.insert(r.id.clone()));
        rules.reverse();
        Self { rules }
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn get(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    pub fn known_paths(&self) -> impl Iterator<Item = (&Rule, &str)> {
        self.rules.iter().filter_map(|r| match &r.matcher {
            Matcher::KnownPath { path } => Some((r, path.as_str())),
            Matcher::ProjectArtifact { .. } | Matcher::PersonalFiles {} | Matcher::Inventory {} => {
                None
            }
        })
    }

    pub fn artifacts(&self) -> impl Iterator<Item = (&Rule, &str, &[String])> {
        self.rules.iter().filter_map(|r| match &r.matcher {
            Matcher::ProjectArtifact { dir_name, markers } => {
                Some((r, dir_name.as_str(), markers.as_slice()))
            }
            Matcher::KnownPath { .. } | Matcher::PersonalFiles {} | Matcher::Inventory {} => None,
        })
    }
}

const MAC: &[Platform] = &[Platform::Macos];
const LINUX: &[Platform] = &[Platform::Linux];
const BOTH: &[Platform] = &[Platform::Macos, Platform::Linux];

fn known(
    id: &str,
    category: Category,
    risk: Risk,
    platforms: &[Platform],
    path: &str,
    description: &str,
) -> Rule {
    Rule {
        id: id.to_owned(),
        category,
        risk,
        description: description.to_owned(),
        platforms: platforms.to_vec(),
        matcher: Matcher::KnownPath {
            path: path.to_owned(),
        },
        managed_git: &[],
        group: false,
    }
}

fn artifact(
    id: &str,
    category: Category,
    risk: Risk,
    dir_name: &str,
    markers: &[&str],
    description: &str,
) -> Rule {
    Rule {
        id: id.to_owned(),
        category,
        risk,
        description: description.to_owned(),
        platforms: BOTH.to_vec(),
        matcher: Matcher::ProjectArtifact {
            dir_name: dir_name.to_owned(),
            markers: markers.iter().map(|m| (*m).to_owned()).collect(),
        },
        managed_git: &[],
        group: false,
    }
}

fn inventory(id: &str, category: Category) -> Rule {
    Rule {
        id: id.to_owned(),
        category,
        risk: Risk::Protected,
        description: crate::inventory::guidance(category).to_owned(),
        platforms: BOTH.to_vec(),
        matcher: Matcher::Inventory {},
        managed_git: &[],
        group: false,
    }
}

fn personal(id: &str, category: Category, description: &str) -> Rule {
    Rule {
        id: id.to_owned(),
        category,
        risk: Risk::Review,
        description: description.to_owned(),
        platforms: BOTH.to_vec(),
        matcher: Matcher::PersonalFiles {},
        managed_git: &[],
        group: false,
    }
}

/// Built-in rules for all platforms.
#[allow(clippy::too_many_lines)]
pub fn builtin() -> Vec<Rule> {
    use Category as C;
    use Risk::{Redownloadable as Redl, Regenerable as Regen, Review};

    const JS_MARKERS: &[&str] = &["package.json"];
    const GRADLE_MARKERS: &[&str] = &[
        "build.gradle",
        "build.gradle.kts",
        "settings.gradle",
        "settings.gradle.kts",
    ];
    const PY_MARKERS: &[&str] = &["pyproject.toml", "requirements.txt", "setup.py", "Pipfile"];

    vec![
        personal(
            "personal-backups",
            C::Backups,
            "Backup copies; review before moving to Trash",
        ),
        personal(
            "personal-incomplete-downloads",
            C::IncompleteDownloads,
            "Downloads unchanged for at least seven days; confirm they are abandoned before moving to Trash",
        ),
        personal(
            "personal-logs",
            C::Logs,
            "Logs, crash reports and diagnostic dumps; review before moving to Trash",
        ),
        inventory("inventory-games", C::Games),
        inventory("inventory-offline-content", C::OfflineContent),
        inventory("inventory-app-leftovers", C::AppLeftovers),
        inventory("inventory-applications", C::Applications),
        inventory("inventory-phone-backups", C::PhoneBackups),
        inventory("inventory-photo-libraries", C::PhotoLibraries),
        inventory("inventory-virtual-machines", C::VirtualMachines),
        inventory("inventory-app-logs", C::Logs),
        inventory("inventory-download-bundles", C::IncompleteDownloads),
        known(
            "steam-shader-cache-macos",
            C::GameCaches,
            Regen,
            MAC,
            "~/Library/Application Support/Steam/steamapps/shadercache",
            "Steam shader cache; rebuilt by the game or Steam",
        ),
        known(
            "steam-shader-cache-linux",
            C::GameCaches,
            Regen,
            LINUX,
            "~/.local/share/Steam/steamapps/shadercache",
            "Steam shader cache; rebuilt by the game or Steam",
        ),
        personal(
            "personal-videos",
            C::Videos,
            "Videos; review before moving to Trash",
        ),
        personal(
            "personal-images",
            C::Images,
            "Images and photos; review before moving to Trash",
        ),
        personal(
            "personal-audio",
            C::Audio,
            "Music and audio; review before moving to Trash",
        ),
        personal(
            "personal-installers",
            C::Installers,
            "Installers and app packages; review before moving to Trash",
        ),
        personal(
            "personal-archives",
            C::Archives,
            "Compressed archives; review before moving to Trash",
        ),
        personal(
            "personal-documents",
            C::Documents,
            "Documents, spreadsheets, presentations and ebooks; review before moving to Trash",
        ),
        personal(
            "personal-disk-images",
            C::DiskImages,
            "Disk and virtual machine images; review before moving to Trash",
        ),
        personal(
            "personal-other-large-files",
            C::OtherLargeFiles,
            "Other large files; review before moving to Trash",
        ),
        // Project build artifacts, found by walking the scan roots.
        artifact(
            "node-modules",
            C::Javascript,
            Regen,
            "node_modules",
            JS_MARKERS,
            "npm/yarn/pnpm dependencies; `npm install` restores them",
        ),
        artifact(
            "next-build",
            C::Javascript,
            Regen,
            ".next",
            JS_MARKERS,
            "Next.js build output",
        ),
        artifact(
            "nuxt-build",
            C::Javascript,
            Regen,
            ".nuxt",
            JS_MARKERS,
            "Nuxt build output",
        ),
        artifact(
            "svelte-kit",
            C::Javascript,
            Regen,
            ".svelte-kit",
            JS_MARKERS,
            "SvelteKit build output",
        ),
        artifact(
            "turbo-cache",
            C::Javascript,
            Regen,
            ".turbo",
            JS_MARKERS,
            "Turborepo local cache",
        ),
        artifact(
            "parcel-cache",
            C::Javascript,
            Regen,
            ".parcel-cache",
            JS_MARKERS,
            "Parcel bundler cache",
        ),
        artifact(
            "angular-cache",
            C::Javascript,
            Regen,
            ".angular",
            &["angular.json"],
            "Angular CLI cache",
        ),
        artifact(
            "elm-stuff",
            C::Javascript,
            Regen,
            "elm-stuff",
            &["elm.json"],
            "Elm build artifacts",
        ),
        artifact(
            "cargo-target",
            C::Rust,
            Regen,
            "target",
            &["Cargo.toml"],
            "Cargo build output; `cargo build` restores it",
        ),
        artifact(
            "gradle-project",
            C::Jvm,
            Regen,
            ".gradle",
            GRADLE_MARKERS,
            "Gradle project cache",
        ),
        artifact(
            "gradle-build",
            C::Jvm,
            Regen,
            "build",
            GRADLE_MARKERS,
            "Gradle build output",
        ),
        artifact(
            "python-venv",
            C::Python,
            Redl,
            ".venv",
            PY_MARKERS,
            "Python virtualenv; reinstall packages to restore",
        ),
        artifact(
            "python-venv-plain",
            C::Python,
            Redl,
            "venv",
            PY_MARKERS,
            "Python virtualenv; reinstall packages to restore",
        ),
        // One per package directory, so a project has dozens.
        Rule {
            group: true,
            ..artifact(
                "pycache",
                C::Python,
                Regen,
                "__pycache__",
                &[],
                "Python bytecode cache",
            )
        },
        artifact(
            "pytest-cache",
            C::Python,
            Regen,
            ".pytest_cache",
            &[],
            "pytest cache",
        ),
        artifact(
            "mypy-cache",
            C::Python,
            Regen,
            ".mypy_cache",
            &[],
            "mypy cache",
        ),
        artifact(
            "ruff-cache",
            C::Python,
            Regen,
            ".ruff_cache",
            &[],
            "ruff cache",
        ),
        // Dependencies are git clones in `checkouts/`, fetched again on the
        // next build: redownloadable, and those clones are SwiftPM's own.
        Rule {
            managed_git: &["checkouts"],
            ..artifact(
                "swiftpm-build",
                C::Apple,
                Redl,
                ".build",
                &["Package.swift"],
                "SwiftPM build output and dependency checkouts",
            )
        },
        artifact(
            "cocoapods-pods",
            C::Apple,
            Redl,
            "Pods",
            &["Podfile"],
            "CocoaPods dependencies; `pod install` restores them",
        ),
        artifact(
            "dart-tool",
            C::Dart,
            Regen,
            ".dart_tool",
            &["pubspec.yaml"],
            "Dart/Flutter tool cache",
        ),
        artifact(
            "elixir-build",
            C::Elixir,
            Regen,
            "_build",
            &["mix.exs"],
            "Mix build output",
        ),
        artifact(
            "elixir-deps",
            C::Elixir,
            Redl,
            "deps",
            &["mix.exs"],
            "Mix dependencies",
        ),
        artifact(
            "stack-work",
            C::Haskell,
            Regen,
            ".stack-work",
            &["stack.yaml"],
            "Haskell Stack build output",
        ),
        artifact(
            "zig-cache",
            C::Native,
            Regen,
            ".zig-cache",
            &["build.zig"],
            "Zig build cache",
        ),
        artifact(
            "zig-out",
            C::Native,
            Regen,
            "zig-out",
            &["build.zig"],
            "Zig build output",
        ),
        artifact(
            "cmake-debug",
            C::Native,
            Regen,
            "cmake-build-debug",
            &["CMakeLists.txt"],
            "CLion CMake debug build",
        ),
        artifact(
            "cmake-release",
            C::Native,
            Regen,
            "cmake-build-release",
            &["CMakeLists.txt"],
            "CLion CMake release build",
        ),
        artifact(
            "terraform-providers",
            C::Infra,
            Redl,
            ".terraform",
            &["*.tf"],
            "Terraform providers and modules; `terraform init` restores them",
        ),
        artifact(
            "composer-vendor",
            C::PackageManager,
            Redl,
            "vendor",
            &["composer.json"],
            "Composer dependencies",
        ),
        // Tool caches in fixed locations.
        known(
            "xcode-derived-data",
            C::Apple,
            Regen,
            MAC,
            "~/Library/Developer/Xcode/DerivedData",
            "Xcode build intermediates and indexes",
        ),
        known(
            "xcode-previews",
            C::Apple,
            Regen,
            MAC,
            "~/Library/Developer/Xcode/UserData/Previews",
            "SwiftUI preview builds",
        ),
        known(
            "xcode-device-support",
            C::Apple,
            Redl,
            MAC,
            "~/Library/Developer/Xcode/iOS DeviceSupport",
            "Device symbol caches; re-created when a device connects",
        ),
        known(
            "xcode-archives",
            C::Apple,
            Review,
            MAC,
            "~/Library/Developer/Xcode/Archives",
            "App archives with dSYMs needed to symbolicate shipped builds",
        ),
        known(
            "simulator-caches",
            C::Apple,
            Regen,
            MAC,
            "~/Library/Developer/CoreSimulator/Caches",
            "iOS Simulator caches",
        ),
        known(
            "cocoapods-cache",
            C::Apple,
            Redl,
            MAC,
            "~/Library/Caches/CocoaPods",
            "CocoaPods download cache",
        ),
        known(
            "homebrew-cache",
            C::PackageManager,
            Redl,
            MAC,
            "~/Library/Caches/Homebrew",
            "Homebrew downloads",
        ),
        known(
            "pip-cache-mac",
            C::Python,
            Redl,
            MAC,
            "~/Library/Caches/pip",
            "pip download cache",
        ),
        known(
            "pip-cache-linux",
            C::Python,
            Redl,
            LINUX,
            "~/.cache/pip",
            "pip download cache",
        ),
        known(
            "uv-cache",
            C::Python,
            Redl,
            BOTH,
            "~/.cache/uv",
            "uv package cache",
        ),
        known(
            "pre-commit-cache",
            C::Python,
            Redl,
            BOTH,
            "~/.cache/pre-commit",
            "pre-commit hook environments",
        ),
        known(
            "npm-cache",
            C::Javascript,
            Redl,
            BOTH,
            "~/.npm/_cacache",
            "npm download cache",
        ),
        known(
            "yarn-cache-mac",
            C::Javascript,
            Redl,
            MAC,
            "~/Library/Caches/Yarn",
            "Yarn download cache",
        ),
        known(
            "yarn-cache-linux",
            C::Javascript,
            Redl,
            LINUX,
            "~/.cache/yarn",
            "Yarn download cache",
        ),
        known(
            "pnpm-store-mac",
            C::Javascript,
            Redl,
            MAC,
            "~/Library/pnpm/store",
            "pnpm content-addressed store",
        ),
        known(
            "pnpm-store-linux",
            C::Javascript,
            Redl,
            LINUX,
            "~/.local/share/pnpm/store",
            "pnpm content-addressed store",
        ),
        known(
            "bun-cache",
            C::Javascript,
            Redl,
            BOTH,
            "~/.bun/install/cache",
            "Bun install cache",
        ),
        known(
            "deno-cache-mac",
            C::Javascript,
            Redl,
            MAC,
            "~/Library/Caches/deno",
            "Deno module cache",
        ),
        known(
            "deno-cache-linux",
            C::Javascript,
            Redl,
            LINUX,
            "~/.cache/deno",
            "Deno module cache",
        ),
        known(
            "node-gyp-cache-mac",
            C::Javascript,
            Redl,
            MAC,
            "~/Library/Caches/node-gyp",
            "node-gyp headers",
        ),
        known(
            "node-gyp-cache-linux",
            C::Javascript,
            Redl,
            LINUX,
            "~/.cache/node-gyp",
            "node-gyp headers",
        ),
        known(
            "playwright-browsers-mac",
            C::Javascript,
            Redl,
            MAC,
            "~/Library/Caches/ms-playwright",
            "Playwright browser downloads",
        ),
        known(
            "playwright-browsers-linux",
            C::Javascript,
            Redl,
            LINUX,
            "~/.cache/ms-playwright",
            "Playwright browser downloads",
        ),
        known(
            "cypress-cache-mac",
            C::Javascript,
            Redl,
            MAC,
            "~/Library/Caches/Cypress",
            "Cypress binary cache",
        ),
        known(
            "cypress-cache-linux",
            C::Javascript,
            Redl,
            LINUX,
            "~/.cache/Cypress",
            "Cypress binary cache",
        ),
        known(
            "cargo-registry-cache",
            C::Rust,
            Redl,
            BOTH,
            "~/.cargo/registry/cache",
            "Downloaded crate archives",
        ),
        known(
            "cargo-git-checkouts",
            C::Rust,
            Redl,
            BOTH,
            "~/.cargo/git/checkouts",
            "Git dependency checkouts",
        ),
        known(
            "gradle-caches",
            C::Jvm,
            Redl,
            BOTH,
            "~/.gradle/caches",
            "Gradle dependency and build cache",
        ),
        known(
            "maven-repository",
            C::Jvm,
            Redl,
            BOTH,
            "~/.m2/repository",
            "Maven local repository",
        ),
        known(
            "go-build-cache-mac",
            C::Go,
            Regen,
            MAC,
            "~/Library/Caches/go-build",
            "Go build cache",
        ),
        known(
            "go-build-cache-linux",
            C::Go,
            Regen,
            LINUX,
            "~/.cache/go-build",
            "Go build cache",
        ),
        known(
            "jetbrains-caches-mac",
            C::Ide,
            Regen,
            MAC,
            "~/Library/Caches/JetBrains",
            "JetBrains IDE caches and indexes",
        ),
        known(
            "jetbrains-caches-linux",
            C::Ide,
            Regen,
            LINUX,
            "~/.cache/JetBrains",
            "JetBrains IDE caches and indexes",
        ),
        known(
            "vscode-cache-mac",
            C::Ide,
            Regen,
            MAC,
            "~/Library/Application Support/Code/Cache",
            "VS Code HTTP cache",
        ),
        known(
            "vscode-cached-data-mac",
            C::Ide,
            Regen,
            MAC,
            "~/Library/Application Support/Code/CachedData",
            "VS Code compiled code cache",
        ),
        known(
            "vscode-vsix-cache-mac",
            C::Ide,
            Redl,
            MAC,
            "~/Library/Application Support/Code/CachedExtensionVSIXs",
            "Downloaded VS Code extension packages",
        ),
        known(
            "vscode-cache-linux",
            C::Ide,
            Regen,
            LINUX,
            "~/.config/Code/Cache",
            "VS Code HTTP cache",
        ),
        known(
            "vscode-cached-data-linux",
            C::Ide,
            Regen,
            LINUX,
            "~/.config/Code/CachedData",
            "VS Code compiled code cache",
        ),
        known(
            "ollama-models",
            C::AiModels,
            Review,
            BOTH,
            "~/.ollama/models",
            "Ollama model weights you pulled",
        ),
        known(
            "huggingface-hub",
            C::AiModels,
            Redl,
            BOTH,
            "~/.cache/huggingface/hub",
            "Hugging Face model and dataset downloads",
        ),
        known(
            "chrome-cache-mac",
            C::Browser,
            Regen,
            MAC,
            "~/Library/Caches/Google/Chrome",
            "Chrome disk cache",
        ),
        known(
            "chrome-cache-linux",
            C::Browser,
            Regen,
            LINUX,
            "~/.cache/google-chrome",
            "Chrome disk cache",
        ),
        known(
            "thumbnails-linux",
            C::Other,
            Regen,
            LINUX,
            "~/.cache/thumbnails",
            "Desktop thumbnail cache",
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(platform: Platform) -> usize {
        Catalog::new(platform, &[]).rules().len()
    }

    #[test]
    fn catalog_sizes_meet_spec_minimums() {
        assert!(
            count(Platform::Macos) >= 30,
            "macOS rules: {}",
            count(Platform::Macos)
        );
        assert!(
            count(Platform::Linux) >= 15,
            "Linux rules: {}",
            count(Platform::Linux)
        );
    }

    #[test]
    fn builtin_ids_are_unique_and_only_inventory_rules_are_protected() {
        let rules = builtin();
        let ids: HashSet<_> = rules.iter().map(|r| &r.id).collect();
        assert_eq!(ids.len(), rules.len());
        assert!(
            rules
                .iter()
                .all(|r| (r.risk == Risk::Protected) == r.is_inventory())
        );
    }

    #[test]
    fn known_paths_are_home_relative() {
        for rule in builtin() {
            if let Matcher::KnownPath { path } = &rule.matcher {
                assert!(path.starts_with("~/"), "{}: {path}", rule.id);
            }
        }
    }

    #[test]
    fn user_rule_overrides_builtin_with_same_id() {
        let mut custom = builtin()
            .into_iter()
            .find(|r| r.id == "node-modules")
            .unwrap();
        custom.risk = Risk::Review;
        let catalog = Catalog::new(Platform::current(), &[custom]);
        assert_eq!(catalog.get("node-modules").unwrap().risk, Risk::Review);
        assert_eq!(
            catalog
                .rules()
                .iter()
                .filter(|r| r.id == "node-modules")
                .count(),
            1
        );
    }

    #[test]
    fn marker_matching_handles_names_and_suffixes() {
        let markers = vec!["Cargo.toml".to_owned(), "*.tf".to_owned()];
        let has = |names: &[&str]| markers_present(&markers, names.iter().map(OsStr::new));
        assert!(has(&["Cargo.toml"]));
        assert!(has(&["main.tf"]));
        assert!(
            !has(&[".tf"]),
            "a bare suffix is not a file with that extension"
        );
        assert!(!has(&["Cargo.lock", "main.tfvars"]));
        assert!(!has(&[]));
    }

    #[test]
    fn every_artifact_rule_matches_positive_and_rejects_negative_fixture() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        for rule in builtin() {
            let Matcher::ProjectArtifact { dir_name, markers } = &rule.matcher else {
                continue;
            };
            let positive = env.home.join(format!("pos-{}", rule.id));
            std::fs::create_dir_all(positive.join(dir_name)).unwrap();
            if let Some(marker) = markers.first() {
                let file = marker.replace('*', "main");
                std::fs::write(positive.join(file), b"").unwrap();
            }
            assert!(
                rule.matches_path(&env, &positive.join(dir_name)),
                "{} positive",
                rule.id
            );

            let wrong_name = positive.join(format!("{dir_name}-other"));
            std::fs::create_dir_all(&wrong_name).unwrap();
            assert!(
                !rule.matches_path(&env, &wrong_name),
                "{} wrong name",
                rule.id
            );

            if !markers.is_empty() {
                let negative = env.home.join(format!("neg-{}", rule.id));
                std::fs::create_dir_all(negative.join(dir_name)).unwrap();
                assert!(
                    !rule.matches_path(&env, &negative.join(dir_name)),
                    "{} without marker",
                    rule.id
                );
            }
        }
    }

    #[test]
    fn every_known_path_rule_matches_only_its_path() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        for rule in builtin() {
            let Matcher::KnownPath { path } = &rule.matcher else {
                continue;
            };
            let target = env.expand(path);
            assert!(rule.matches_path(&env, &target), "{} positive", rule.id);
            assert!(
                !rule.matches_path(&env, &target.join("child")),
                "{} child",
                rule.id
            );
            assert!(!rule.matches_path(&env, &env.home), "{} home", rule.id);
        }
    }
}
