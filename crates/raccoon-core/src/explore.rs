//! Read-only "where did my disk go" listing of a directory's children.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use rayon::prelude::*;
use serde::{Deserialize, Serialize};

use crate::size::{self, Progress};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub bytes: u64,
    pub files: u64,
    pub newest_mtime: i64,
}

/// Measures every child of `dir`, largest first.
pub fn children(
    dir: &Path,
    progress: &Progress,
    cancel: &AtomicBool,
) -> std::io::Result<Vec<Entry>> {
    let paths: Vec<PathBuf> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    let mut entries: Vec<Entry> = paths
        .into_par_iter()
        .filter_map(|path| {
            let meta = fs::symlink_metadata(&path).ok()?;
            let usage = size::measure(&path, progress, cancel);
            Some(Entry {
                is_dir: meta.is_dir(),
                bytes: usage.bytes,
                files: usage.files,
                newest_mtime: usage.newest_mtime,
                path,
            })
        })
        .collect();
    entries.sort_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.path.cmp(&b.path)));
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_children_largest_first() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("big")).unwrap();
        fs::write(dir.path().join("big/f"), vec![0u8; 100_000]).unwrap();
        fs::write(dir.path().join("small"), b"x").unwrap();
        let entries = children(dir.path(), &Progress::default(), &AtomicBool::new(false)).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].path.ends_with("big") && entries[0].is_dir);
        assert!(entries[0].bytes > entries[1].bytes);
    }
}
