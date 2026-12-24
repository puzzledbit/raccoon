//! One bounded background copy/comparison job per browser server.
use super::{Api, Reply, State, error, json, parse};
use raccoon_core::{duplicates::Report, scan::Identity, transfer, workflows::Archive};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

static SERIAL: AtomicU64 = AtomicU64::new(0);
#[derive(Debug)]
pub(super) struct Operation {
    pub id: String,
    pub kind: &'static str,
    pub cancel: AtomicBool,
    pub files: AtomicUsize,
    pub bytes: AtomicU64,
    pub transfer: transfer::Progress,
    result: Mutex<Option<Result<Value, String>>>,
}
impl Operation {
    pub fn running(&self) -> bool {
        self.result
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_none()
    }
    fn snapshot(&self) -> Value {
        let result = self.result.lock().unwrap_or_else(PoisonError::into_inner);
        let state = match result.as_ref() {
            None => "running",
            Some(Ok(_)) => "complete",
            Some(Err(_)) if self.cancel.load(Ordering::Relaxed) => "cancelled",
            Some(Err(_)) => "failed",
        };
        let failure = result.as_ref().and_then(|r| r.as_ref().err());
        let progress = if self.kind == "archive" {
            json!(self.transfer.snapshot())
        } else {
            json!({"phase":"comparing","files":self.files.load(Ordering::Relaxed),"bytes":self.bytes.load(Ordering::Relaxed)})
        };
        json!({"id":self.id,"kind":self.kind,"state":state,"cancel_requested":self.cancel.load(Ordering::Relaxed),"error":failure,"progress":progress})
    }
}
pub(super) enum Completed {
    Duplicates(Report, BTreeMap<PathBuf, Identity>),
    Archive(Archive),
}
impl Completed {
    fn publish(self, state: &mut State) -> Value {
        match self {
            Self::Duplicates(report, identities) => {
                let result = json!({"partial":report.incomplete(),"report":report});
                state.features.duplicates = Some((report, identities));
                result
            }
            Self::Archive(archive) => {
                let result = json!(archive);
                state.features.archive = Some(archive);
                result
            }
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Id {
    id: String,
}

impl Api {
    pub(super) fn operation_running(&self) -> bool {
        self.with_state(|s| s.features.operation.as_ref().is_some_and(|op| op.running()))
    }
    pub(super) fn start_operation(
        &self,
        kind: &'static str,
        run: impl FnOnce(&Operation) -> Result<Completed, String> + Send + 'static,
    ) -> Result<Reply, Reply> {
        let operation = Arc::new(Operation {
            id: format!("op-{}", SERIAL.fetch_add(1, Ordering::Relaxed)),
            kind,
            cancel: AtomicBool::new(false),
            files: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            transfer: transfer::Progress::default(),
            result: Mutex::new(None),
        });
        self.with_state(|s| {
            if s.features.operation.as_ref().is_some_and(|op| op.running()) {
                return Err(error(
                    409,
                    "usage",
                    "A copy or comparison is already running",
                ));
            }
            if kind == "archive" {
                s.features.archive = None;
            } else {
                s.features.duplicates = None;
            }
            s.features.operation = Some(Arc::clone(&operation));
            Ok(())
        })?;
        let worker = Arc::clone(&operation);
        let state = Arc::clone(&self.state);
        let spawned=std::thread::Builder::new().name(format!("raccoon-{kind}")).spawn(move||{
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||run(&worker))).unwrap_or_else(|_|Err("The background worker stopped unexpectedly; originals were kept".to_owned()));
            let mut state=state.lock().unwrap_or_else(PoisonError::into_inner);
            let result=if worker.cancel.load(Ordering::Relaxed) {Err("Cancelled; originals were kept. Partial copies may remain in the destination".to_owned())}else{result.map(|result|result.publish(&mut state))};
            *worker.result.lock().unwrap_or_else(PoisonError::into_inner)=Some(result);
        });
        if let Err(failure) = spawned {
            *operation
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some(Err(failure.to_string()));
            return Err(error(503, "error", "Could not start the background worker"));
        }
        Ok((202, json!({"operation":operation.snapshot()})))
    }
    pub(super) fn operation_status(&self) -> Reply {
        self.with_state(|s| {
            (
                200,
                json!({"operation":s.features.operation.as_ref().map(|op|op.snapshot())}),
            )
        })
    }
    pub(super) fn operation_result(&self, id: Option<&str>) -> Result<Reply, Reply> {
        self.with_state(|s| {
            let operation = s
                .features
                .operation
                .as_ref()
                .filter(|op| Some(op.id.as_str()) == id)
                .ok_or_else(|| error(404, "not_found", "This operation is no longer available"))?;
            let result = operation
                .result
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match result.as_ref() {
                None => Err(error(409, "usage", "The operation is still running")),
                Some(Ok(result)) => Ok((200, result.clone())),
                Some(Err(failure)) => Err(error(409, "error", failure)),
            }
        })
    }
    pub(super) fn operation_cancel(&self, body: &[u8]) -> Result<Reply, Reply> {
        let request: Id = parse(body)?;
        self.with_state(|s| {
            let operation = s
                .features
                .operation
                .as_ref()
                .filter(|op| op.id == request.id)
                .ok_or_else(|| error(404, "not_found", "This operation is no longer available"))?;
            if !operation.running() {
                return Err(error(409, "usage", "This operation has already finished"));
            }
            operation.cancel.store(true, Ordering::Relaxed);
            Ok((200, json!({"cancel_requested":true})))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scan_scope_checks_home_boundary_and_deduplicates_folders() {
        let home = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let mut env = raccoon_core::Env::with_home(home.path()).unwrap();
        env.isolated = true;
        std::fs::create_dir(env.home.join("Downloads")).unwrap();
        let api = Api::new(env);
        assert_eq!(
            api.scan_roots(&[outside.path().display().to_string()])
                .unwrap_err()
                .0,
            400
        );
        assert_eq!(
            api.scan_roots(&["~/missing".to_owned()]).unwrap_err().0,
            404
        );
        assert_eq!(
            api.scan_roots(&vec!["~/Downloads".to_owned(); 33])
                .unwrap_err()
                .0,
            400
        );
        let roots = api
            .scan_roots(&["~/Downloads".to_owned(), "~/Downloads".to_owned()])
            .unwrap();
        assert_eq!(roots, vec![api.env.home.join("Downloads")]);
        assert_eq!(api.scan_roots(&[]).unwrap(), Vec::<PathBuf>::new());
        assert_eq!(api.status().1["started"], false);
    }
    #[test]
    fn cancellation_blocks_repeated_jobs_and_never_publishes_an_archive() {
        let temp = tempfile::tempdir().unwrap();
        let mut env = raccoon_core::Env::with_home(temp.path()).unwrap();
        env.isolated = true;
        let api = Api::new(env);
        let (started_send, started) = std::sync::mpsc::channel();
        let (release, wait) = std::sync::mpsc::channel();
        let directory = temp.path().to_owned();
        let reply = api
            .start_operation("archive", move |_| {
                started_send.send(()).unwrap();
                wait.recv().unwrap();
                Ok(Completed::Archive(Archive {
                    directory,
                    same_filesystem: true,
                    copies: Vec::new(),
                }))
            })
            .unwrap();
        started.recv().unwrap();
        let id = reply.1["operation"]["id"].as_str().unwrap();
        assert_eq!(
            api.start_operation("duplicates", |_| unreachable!())
                .unwrap_err()
                .0,
            409
        );
        assert_eq!(api.handle("POST", "/api/remove", b"{\"ids\":[]}").0, 409);
        assert_eq!(
            api.operation_cancel(&serde_json::to_vec(&json!({"id":id})).unwrap())
                .unwrap()
                .0,
            200
        );
        release.send(()).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while api.operation_running() {
            assert!(
                std::time::Instant::now() < deadline,
                "Worker did not finish"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(api.operation_status().1["operation"]["state"], "cancelled");
        assert!(api.with_state(|state| state.features.archive.is_none()));
        assert_eq!(api.operation_result(Some(id)).unwrap_err().0, 409);
        assert_eq!(
            api.operation_cancel(b"{\"id\":\"missing\"}").unwrap_err().0,
            404
        );
    }
}
