//! Shared, metadata-only filters for Clean and Explore.

use std::path::{Path, PathBuf};

use crate::{personal, rules::Category, scan::Item};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Screenshots,
    ScreenRecordings,
    OldDownloads,
    RecentDownloads,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub text: String,
    terms: Vec<String>,
    minimum: u64,
    older_than: Option<i64>,
    extension: Option<String>,
    kind: Option<Kind>,
    now: i64,
    home: Option<PathBuf>,
}

impl Filter {
    pub fn parse(text: String, now: i64) -> Result<Self, String> {
        let mut filter = Self {
            now,
            ..Self::default()
        };
        for term in text.split_whitespace() {
            if let Some(size) = term.strip_prefix("min:") {
                filter.minimum = size
                    .parse::<u64>()
                    .ok()
                    .and_then(|n| n.checked_mul(1024 * 1024))
                    .ok_or_else(|| "Use min:100 for a minimum of 100 MiB.".to_owned())?;
            } else if let Some(age) = term.strip_prefix("older:") {
                let age = crate::time::parse_duration(age).map_err(|_| {
                    "Use older:30d for a modification age of at least 30 days.".to_owned()
                })?;
                let seconds =
                    i64::try_from(age.as_secs()).map_err(|_| "Age is too large.".to_owned())?;
                filter.older_than = Some(now.saturating_sub(seconds));
            } else if let Some(extension) = term.strip_prefix("ext:") {
                let extension = extension.trim_start_matches('.');
                if extension.is_empty() {
                    return Err("Use ext:zip to match ZIP files.".to_owned());
                }
                filter.extension = Some(extension.to_lowercase());
            } else if let Some(kind) = term.strip_prefix("kind:") {
                filter.kind = Some(match kind {
                    "screenshots" => Kind::Screenshots,
                    "screen-recordings" => Kind::ScreenRecordings,
                    "old-downloads" => Kind::OldDownloads,
                    "recent-downloads" => Kind::RecentDownloads,
                    _ => return Err("Use kind:screenshots, kind:screen-recordings, kind:old-downloads or kind:recent-downloads.".to_owned()),
                });
            } else {
                filter.terms.push(term.to_lowercase());
            }
        }
        filter.text = text;
        Ok(filter)
    }

    #[must_use]
    pub fn in_home(mut self, home: &Path) -> Self {
        self.home = Some(home.to_path_buf());
        self
    }

    pub fn matches_item(&self, item: &Item) -> bool {
        let is_dir = std::fs::symlink_metadata(&item.path).map_or(item.artifact, |m| m.is_dir());
        self.matches(&item.path, is_dir, item.bytes, item.newest_mtime)
    }

    pub fn matches(&self, path: &Path, is_dir: bool, bytes: u64, modified: i64) -> bool {
        bytes >= self.minimum
            && self.older_than.is_none_or(|cutoff| modified <= cutoff)
            && self.extension.as_ref().is_none_or(|ext| {
                !is_dir
                    && path
                        .extension()
                        .is_some_and(|e| e.to_string_lossy().to_lowercase() == *ext)
            })
            && self
                .kind
                .is_none_or(|kind| !is_dir && self.matches_kind(kind, path, modified))
            && (self.terms.is_empty() || {
                let path = path.to_string_lossy().to_lowercase();
                self.terms.iter().all(|term| path.contains(term))
            })
    }

    fn matches_kind(&self, kind: Kind, path: &Path, modified: i64) -> bool {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase()
            .replace(['_', '-'], " ");
        let parent = path
            .parent()
            .and_then(Path::file_name)
            .unwrap_or_default()
            .to_string_lossy()
            .to_lowercase()
            .replace(['_', '-'], " ");
        match kind {
            Kind::Screenshots => {
                personal::category(path) == Category::Images
                    && ([
                        "screenshot",
                        "screen shot",
                        "bildschirmfoto",
                        "capture d’écran",
                        "capture d'ecran",
                        "captura de pantalla",
                    ]
                    .iter()
                    .any(|prefix| name.starts_with(prefix))
                        || matches!(parent.as_str(), "screenshots" | "screen shots"))
            }
            Kind::ScreenRecordings => {
                personal::category(path) == Category::Videos
                    && (["screen recording", "screencast"]
                        .iter()
                        .any(|prefix| name.starts_with(prefix))
                        || matches!(parent.as_str(), "screen recordings" | "screencasts"))
            }
            Kind::OldDownloads | Kind::RecentDownloads => {
                let cutoff = self.now.saturating_sub(30 * 86_400);
                self.home
                    .as_ref()
                    .is_some_and(|home| path.starts_with(home.join("Downloads")))
                    && if kind == Kind::OldDownloads {
                        modified <= cutoff
                    } else {
                        modified > cutoff
                    }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: i64 = 1_800_000_000;

    fn matches(query: &str, relative: &str, age_days: i64) -> bool {
        let home = Path::new("/fixture/home");
        Filter::parse(query.to_owned(), NOW)
            .unwrap()
            .in_home(home)
            .matches(
                &home.join(relative),
                false,
                2 * 1024 * 1024,
                NOW - age_days * 86_400,
            )
    }

    #[test]
    fn capture_filters_check_type_and_filename_or_folder_without_reading_contents() {
        for name in [
            "Desktop/Screenshot 2026-12-23.png",
            "Pictures/Screen Shot 2026.jpg",
            "Pictures/Screenshots/renamed.HEIC",
        ] {
            assert!(matches("kind:screenshots", name, 1), "{name}");
        }
        for name in [
            "Desktop/Screenshot.txt",
            "Pictures/holiday.jpg",
            "Movies/Screen Recording.mov",
        ] {
            assert!(!matches("kind:screenshots", name, 1), "{name}");
        }
        for name in [
            "Desktop/Screen Recording 2026.mov",
            "Movies/Screencasts/demo.mp4",
            "Desktop/screen_recording_2026.MP4",
        ] {
            assert!(matches("kind:screen-recordings", name, 1), "{name}");
        }
        assert!(!matches("kind:screen-recordings", "Movies/holiday.mp4", 1));
        assert!(!matches(
            "kind:screen-recordings",
            "Desktop/Screen Recording.txt",
            1
        ));
    }

    #[test]
    fn download_filters_use_only_home_downloads_and_have_complementary_age_boundaries() {
        for (age, old, recent) in [(29, false, true), (30, true, false), (31, true, false)] {
            assert_eq!(
                matches("kind:old-downloads", "Downloads/setup.dmg", age),
                old
            );
            assert_eq!(
                matches("kind:recent-downloads", "Downloads/setup.dmg", age),
                recent
            );
        }
        assert!(!matches("kind:old-downloads", "Documents/setup.dmg", 60));
        assert!(!matches(
            "kind:old-downloads",
            "Repositories/demo/Downloads/setup.dmg",
            60
        ));
        let filter = Filter::parse("kind:old-downloads".to_owned(), NOW)
            .unwrap()
            .in_home(Path::new("/fixture/home"));
        assert!(!filter.matches(Path::new("/fixture/home/Downloads/folder"), true, 10, 0));
    }

    #[test]
    fn typed_filters_combine_and_invalid_syntax_is_reported() {
        assert!(matches(
            "kind:screenshots ext:png older:30d min:1",
            "Desktop/Screenshot.png",
            31
        ));
        assert!(!matches(
            "kind:screenshots ext:png older:30d min:3",
            "Desktop/Screenshot.png",
            31
        ));
        for query in ["kind:unknown", "min:huge", "older:forever", "ext:"] {
            assert!(Filter::parse(query.to_owned(), NOW).is_err(), "{query}");
        }
    }
}
