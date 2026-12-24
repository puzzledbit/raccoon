//! Shared, observable copy progress. Cancellation never removes originals.
use serde::Serialize;
use std::{
    io,
    path::PathBuf,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
};

#[derive(Debug, Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub total_files: AtomicU64,
    pub bytes: AtomicU64,
    pub total_bytes: AtomicU64,
    pub verified_bytes: AtomicU64,
    phase: AtomicU8,
    pub directory: Mutex<Option<PathBuf>>,
}
#[derive(Debug, Serialize)]
pub struct Snapshot {
    pub files: u64,
    pub total_files: u64,
    pub bytes: u64,
    pub total_bytes: u64,
    pub verified_bytes: u64,
    pub phase: &'static str,
    pub directory: Option<PathBuf>,
}
impl Progress {
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            files: self.files.load(Ordering::Relaxed),
            total_files: self.total_files.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            total_bytes: self.total_bytes.load(Ordering::Relaxed),
            verified_bytes: self.verified_bytes.load(Ordering::Relaxed),
            phase: match self.phase.load(Ordering::Relaxed) {
                1 => "copying",
                2 => "verifying",
                3 => "complete",
                _ => "preparing",
            },
            directory: self
                .directory
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone(),
        }
    }
    pub(crate) fn phase(&self, value: u8) {
        self.phase.store(value, Ordering::Relaxed);
    }
}
pub fn check_cancelled(cancel: &AtomicBool) -> io::Result<()> {
    if cancel.load(Ordering::Relaxed) {
        Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "Operation cancelled; originals were kept",
        ))
    } else {
        Ok(())
    }
}
