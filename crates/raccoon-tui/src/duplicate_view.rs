use std::io;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use raccoon_core::duplicates::{self, Report};

#[derive(Debug, Default)]
pub struct DuplicateState {
    pub root: Option<PathBuf>,
    pub report: Option<Report>,
    pub message: Option<String>,
    pub cursor: usize,
    worker: Option<Worker>,
}

#[derive(Debug)]
struct Worker {
    cancel: Arc<AtomicBool>,
    progress: Arc<AtomicUsize>,
    result: Receiver<io::Result<Report>>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
    }
}

impl DuplicateState {
    pub fn start(&mut self, root: PathBuf) {
        if self.worker.is_some() {
            return;
        }
        let (tx, result) = mpsc::channel();
        let cancel = Arc::new(AtomicBool::new(false));
        let progress = Arc::new(AtomicUsize::new(0));
        self.root = Some(root.clone());
        self.report = None;
        self.message = None;
        self.cursor = 0;
        self.worker = Some(Worker {
            cancel: Arc::clone(&cancel),
            progress: Arc::clone(&progress),
            result,
        });
        thread::spawn(move || {
            let _ = tx.send(duplicates::discover(&root, 1, &cancel, &progress));
        });
    }

    pub fn progress(&self) -> Option<usize> {
        self.worker
            .as_ref()
            .map(|worker| worker.progress.load(Ordering::Relaxed))
    }

    pub fn cancel(&mut self) {
        if let Some(worker) = &self.worker {
            worker.cancel.store(true, Ordering::Relaxed);
            self.message = Some("Cancelling scan…".to_owned());
        }
    }

    pub fn poll(&mut self) {
        let Some(worker) = &self.worker else { return };
        let result = match worker.result.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err(io::Error::other("worker stopped unexpectedly")),
        };
        if worker.cancel.load(Ordering::Relaxed) {
            self.message = Some("Duplicate scan cancelled.".to_owned());
        } else {
            match result {
                Ok(report) => self.report = Some(report),
                Err(error) => self.message = Some(format!("Duplicate scan failed: {error}")),
            }
        }
        self.worker = None;
    }

    pub fn paths(&self) -> impl Iterator<Item = (&duplicates::Group, &PathBuf)> {
        self.report
            .iter()
            .flat_map(|report| report.groups.iter())
            .flat_map(|group| group.paths.iter().map(move |path| (group, path)))
    }
}
