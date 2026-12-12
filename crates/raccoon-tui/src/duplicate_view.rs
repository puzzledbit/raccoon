use std::collections::HashSet;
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
    pub kept: HashSet<PathBuf>,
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
        self.kept.clear();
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

    pub fn paths(&self) -> impl Iterator<Item = (&duplicates::Group, &PathBuf, i64)> {
        self.report
            .iter()
            .flat_map(|report| report.groups.iter())
            .flat_map(|group| {
                group
                    .paths
                    .iter()
                    .zip(&group.modified)
                    .map(move |(path, &modified)| (group, path, modified))
            })
    }

    pub fn mark_keep(&mut self) {
        let Some((group, path, _)) = self.paths().nth(self.cursor) else {
            return;
        };
        let selected = path.clone();
        let previous = group
            .paths
            .iter()
            .find(|path| self.kept.contains(*path))
            .cloned();
        if let Some(previous) = previous {
            self.kept.remove(&previous);
        }
        self.kept.insert(selected);
    }

    pub fn export(&self) -> Option<String> {
        let remaining: Vec<_> = self
            .report
            .as_ref()?
            .groups
            .iter()
            .filter(|group| group.paths.iter().any(|path| self.kept.contains(path)))
            .flat_map(|group| group.paths.iter())
            .filter(|path| !self.kept.contains(*path))
            .map(|path| path.to_string_lossy())
            .collect();
        if remaining.is_empty() {
            return None;
        }
        serde_json::to_string_pretty(&remaining).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use raccoon_core::duplicates::Group;

    #[test]
    fn export_excludes_the_kept_copy_and_unreviewed_groups() {
        let group = |names: &[&str]| Group {
            logical_bytes: 1,
            paths: names.iter().map(PathBuf::from).collect(),
            modified: vec![0; names.len()],
            extra_allocated_bytes: 1,
        };
        let mut state = DuplicateState {
            report: Some(Report {
                groups: vec![group(&["/a", "/b"]), group(&["/c", "/d"])],
                ..Report::default()
            }),
            ..DuplicateState::default()
        };
        assert_eq!(state.export(), None);
        state.mark_keep();
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&state.export().unwrap()).unwrap(),
            ["/b"]
        );
        state.cursor = 1;
        state.mark_keep();
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&state.export().unwrap()).unwrap(),
            ["/a"]
        );
    }
}
