//! Metadata-only classification of personal files. A category is a review
//! aid, never evidence that a file is disposable.

use std::path::Path;

use crate::{env::Env, rules::Category};

pub const FILE_CATEGORIES: &[Category] = &[
    Category::Videos,
    Category::Images,
    Category::Audio,
    Category::Installers,
    Category::Archives,
    Category::Documents,
    Category::DiskImages,
    Category::OtherLargeFiles,
    Category::Backups,
    Category::IncompleteDownloads,
    Category::Logs,
];

pub fn category(path: &Path) -> Category {
    let extension = path
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match extension.as_str() {
        "part" | "partial" | "crdownload" | "download" | "filepart" => {
            Category::IncompleteDownloads
        }
        "bak" | "backup" | "old" | "orig" => Category::Backups,
        "log" | "ips" | "crash" | "dmp" | "core" => Category::Logs,
        "mp4" | "m4v" | "mov" | "mkv" | "avi" | "webm" | "wmv" | "mpg" | "mpeg" | "mts"
        | "m2ts" | "3gp" | "flv" => Category::Videos,
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "heif" | "avif" | "tif" | "tiff"
        | "bmp" | "svg" | "raw" | "dng" | "cr2" | "cr3" | "nef" | "arw" | "psd" | "xcf" => {
            Category::Images
        }
        "mp3" | "m4a" | "aac" | "wav" | "flac" | "aiff" | "aif" | "ogg" | "opus" | "wma"
        | "alac" => Category::Audio,
        "dmg" | "pkg" | "mpkg" | "apk" | "apks" | "aab" | "ipa" | "exe" | "msi" | "msix"
        | "deb" | "rpm" | "appimage" => Category::Installers,
        "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "zst" | "tgz" | "tbz2" | "txz"
        | "lz" | "lzma" => Category::Archives,
        "pdf" | "doc" | "docx" | "odt" | "rtf" | "txt" | "md" | "pages" | "xls" | "xlsx"
        | "ods" | "csv" | "numbers" | "ppt" | "pptx" | "odp" | "key" | "epub" | "mobi" | "azw"
        | "azw3" => Category::Documents,
        "iso" | "img" | "vhd" | "vhdx" | "vmdk" | "vdi" | "qcow" | "qcow2" | "sparseimage" => {
            Category::DiskImages
        }
        _ if path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().ends_with('~')) =>
        {
            Category::Backups
        }
        _ => Category::OtherLargeFiles,
    }
}

/// Only visible personal files inside home. App-managed data, bundles and
/// hidden files are deliberately outside this general-purpose rule.
pub fn in_scope(env: &Env, path: &Path) -> bool {
    let Ok(relative) = path.strip_prefix(&env.home) else {
        return false;
    };
    !relative.as_os_str().is_empty()
        && !relative.starts_with("Library")
        && !relative.starts_with("Applications")
        && !relative.components().any(|c| {
            let name = c.as_os_str().to_string_lossy();
            name.starts_with('.')
        })
        && !relative.parent().is_some_and(|parent| {
            parent
                .components()
                .any(|c| is_bundle(Path::new(c.as_os_str())))
        })
}

pub fn is_bundle(path: &Path) -> bool {
    path.extension().and_then(|s| s.to_str()).is_some_and(|s| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "app"
                | "bundle"
                | "framework"
                | "photoslibrary"
                | "photolibrary"
                | "musiclibrary"
                | "tvlibrary"
                | "sparsebundle"
                | "pkg"
                | "mpkg"
                | "pages"
                | "numbers"
                | "key"
                | "rtfd"
                | "band"
                | "logicx"
                | "imovielibrary"
                | "fcpbundle"
                | "fcplibrary"
                | "pvm"
                | "vmwarevm"
                | "utm"
                | "download"
        )
    })
}

impl Category {
    pub fn is_personal(self) -> bool {
        FILE_CATEGORIES.contains(&self)
    }

    pub fn personal_min_bytes(self) -> u64 {
        if self == Self::OtherLargeFiles {
            100 * 1024 * 1024
        } else {
            1024 * 1024
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Catalog;

    #[test]
    fn personal_rules_match_their_type_and_reject_other_types_and_application_data() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_home(dir.path()).unwrap();
        let catalog = Catalog::new(env.platform, &[]);
        let examples = [
            ("movie.MP4", Category::Videos),
            ("photo.HEIC", Category::Images),
            ("song.flac", Category::Audio),
            ("setup.dmg", Category::Installers),
            ("android.apk", Category::Installers),
            ("backup.tar.gz", Category::Archives),
            ("report.pdf", Category::Documents),
            ("sheet.xlsx", Category::Documents),
            ("report.pages", Category::Documents),
            ("book.epub", Category::Documents),
            ("machine.qcow2", Category::DiskImages),
            ("unknown", Category::OtherLargeFiles),
            ("report.bak", Category::Backups),
            ("debug.log", Category::Logs),
            ("setup.crdownload", Category::IncompleteDownloads),
        ];
        for (name, expected) in examples {
            let path = env.home.join("Downloads").join(name);
            assert_eq!(category(&path), expected);
            for rule in catalog.rules().iter().filter(|r| r.is_personal_file()) {
                assert_eq!(
                    rule.matches_path(&env, &path),
                    rule.category == expected,
                    "{}: {name}",
                    rule.id
                );
                for prefix in [
                    ".hidden",
                    "Library",
                    "Applications",
                    "Example.app",
                    "Photos.photoslibrary",
                    "Report.pages",
                ] {
                    assert!(!rule.matches_path(&env, &env.home.join(prefix).join(name)));
                }
                assert!(!rule.matches_path(&env, &env.home));
                assert!(!rule.matches_path(&env, &env.home.parent().unwrap().join(name)));
            }
        }
    }
}
