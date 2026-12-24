//! The web UI's JSON API. The browser acts as the human at this machine,
//! with the same authority as the TUI; it is reached only through the
//! guard in `guard.rs`.
//!
//! Responses reuse the `raccoon.v1` documents where one exists. The few
//! web-only shapes (`status`, the scan and pending wrappers, consent
//! requests) are an internal contract between this server and its page.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use raccoon_core::config::RemoveMode;
use raccoon_core::docker::DockerUsage;
use raccoon_core::document::{ExploreDocument, HistoryDocument, ScanDocument};
use raccoon_core::env::ResolveError;
use raccoon_core::exec::Actor;
use raccoon_core::plan::{Plan, Selection};
use raccoon_core::scan::{ScanOptions, ScanReport};
use raccoon_core::schema;
use raccoon_core::session::SessionError;
use raccoon_core::size::Progress;
use raccoon_core::util::now;
use raccoon_core::{Env, Session};
use serde::Deserialize;
use serde_json::{Value, json};

#[path = "features.rs"]
mod features;
#[path = "jobs.rs"]
mod jobs;

/// A response: HTTP status and JSON body.
pub type Reply = (u16, Value);

const EXPLORE_LIMIT: usize = 200;
const HISTORY_LIMIT: usize = 50;

/// Every route, so a known path with the wrong method gets 405, not 404.
const ROUTES: &[(&str, &str)] = &[
    ("GET", "/api/status"),
    ("GET", "/api/dashboard"),
    ("POST", "/api/preview"),
    ("POST", "/api/reveal"),
    ("POST", "/api/duplicates/scan"),
    ("POST", "/api/duplicates/remove"),
    ("POST", "/api/archive/copy"),
    ("POST", "/api/archive/trash"),
    ("GET", "/api/operations/status"),
    ("GET", "/api/operations/result"),
    ("POST", "/api/operations/cancel"),
    ("GET", "/api/insights"),
    ("POST", "/api/preferences"),
    ("POST", "/api/alerts"),
    ("POST", "/api/scan/start"),
    ("POST", "/api/scan/cancel"),
    ("GET", "/api/scan"),
    ("GET", "/api/explore"),
    ("POST", "/api/suggest"),
    ("POST", "/api/remove"),
    ("GET", "/api/pending"),
    ("POST", "/api/pending/approve"),
    ("POST", "/api/pending/reject"),
    ("GET", "/api/history"),
    ("POST", "/api/restore"),
];

#[derive(Debug, Default)]
struct State {
    features: features::State,
    /// The latest completed scan, with Docker's report taken alongside.
    scan: Option<(ScanReport, Option<DockerUsage>)>,
    /// The scan in progress, if any.
    job: Option<Job>,
    /// Bumped by every change on disk, so a scan that started before it
    /// is not kept as current.
    generation: u64,
    /// Whether a scan was ever started; the page starts the first one.
    started: bool,
    roots: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct Job {
    progress: Arc<Progress>,
    cancel: Arc<AtomicBool>,
}

/// Builds the advisor for a request; tests replace it.
type AdvisorFactory = fn(
    &raccoon_core::config::AiConfig,
) -> Result<Box<dyn raccoon_ai::Advisor>, raccoon_ai::AiError>;

fn configured_advisor(
    config: &raccoon_core::config::AiConfig,
) -> Result<Box<dyn raccoon_ai::Advisor>, raccoon_ai::AiError> {
    raccoon_ai::advisor_for(config, None)
}

pub struct Api {
    env: Env,
    state: Arc<Mutex<State>>,
    /// Docker program, replaced in tests.
    docker: PathBuf,
    advisor: AdvisorFactory,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("env", &self.env)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ids {
    ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reject {
    ids: Vec<String>,
    #[serde(default)]
    remember: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Restore {
    op_id: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Suggest {
    /// The user agreed, in the page's dialog, to send item metadata to the
    /// remote backend for this request.
    #[serde(default)]
    consent: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanRequest {
    #[serde(default)]
    roots: Vec<String>,
}

fn document(kind: &str, body: &impl serde::Serialize) -> Reply {
    match schema::wrap(kind, body) {
        Ok(doc) => (200, doc),
        Err(e) => error(500, "error", &format!("cannot report the result: {e}")),
    }
}

fn error(status: u16, code: &str, message: &str) -> Reply {
    (status, schema::error(code, message))
}

fn session_error(e: &SessionError) -> Reply {
    match e {
        SessionError::UnknownPending(_) => error(404, "not_found", &e.to_string()),
        SessionError::Plan(_) => error(400, "usage", &e.to_string()),
        SessionError::Restore(_) => error(409, "error", &e.to_string()),
        _ => error(500, "error", &e.to_string()),
    }
}

fn internal(e: &impl std::fmt::Display) -> Reply {
    error(500, "error", &e.to_string())
}

fn parse<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, Reply> {
    serde_json::from_slice(body).map_err(|e| error(400, "usage", &format!("bad request body: {e}")))
}

/// The value of `name` in a URL query, percent-decoded.
pub(crate) fn query(path: &str, name: &str) -> Option<String> {
    let (_, query) = path.split_once('?')?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| percent_decode(value))
    })
}

fn percent_decode(raw: &str) -> String {
    let hex = |b: u8| {
        char::from(b)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    };
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let pair = (
            bytes.get(i + 1).copied().and_then(hex),
            bytes.get(i + 2).copied().and_then(hex),
        );
        match (bytes[i], pair) {
            (b'%', (Some(high), Some(low))) => {
                out.push(high << 4 | low);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            (b, _) => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

impl Api {
    pub fn new(env: Env) -> Self {
        Self {
            env,
            state: Arc::default(),
            docker: PathBuf::from("docker"),
            advisor: configured_advisor,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_advisor(mut self, advisor: AdvisorFactory) -> Self {
        self.advisor = advisor;
        self
    }

    #[cfg(test)]
    #[must_use]
    pub fn with_docker(mut self, program: PathBuf) -> Self {
        self.docker = program;
        self
    }

    /// Whether a scan is running; the server does not stop while one is.
    pub fn scanning(&self) -> bool {
        self.with_state(|s| {
            s.job.is_some()
                || s.features
                    .operation
                    .as_ref()
                    .is_some_and(|operation| operation.running())
        })
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Something changed on disk: the cached scan no longer describes it.
    fn invalidate(&self) {
        self.with_state(|s| {
            s.scan = None;
            s.generation += 1;
        });
    }

    /// The config is reloaded per request, so edits apply at once.
    fn session(&self) -> Result<Session, Reply> {
        Session::load(self.env.clone()).map_err(|e| {
            error(
                500,
                "error",
                &format!("{e}; fix the raccoon config and reload the page"),
            )
        })
    }

    fn resolve(&self, raw: &str) -> Result<PathBuf, Reply> {
        self.env.resolve(raw).map_err(|e| match e {
            ResolveError::Relative(_) => error(400, "usage", &e.to_string()),
            ResolveError::Missing { .. } => error(404, "not_found", &e.to_string()),
        })
    }

    /// Routes an API request that passed the guard. `path` includes the
    /// query string.
    pub fn handle(&self, method: &str, path: &str, body: &[u8]) -> Reply {
        let route = path.split('?').next().unwrap_or_default();
        if method == "POST"
            && matches!(
                route,
                "/api/remove"
                    | "/api/restore"
                    | "/api/pending/approve"
                    | "/api/duplicates/remove"
                    | "/api/archive/trash"
            )
            && self.operation_running()
        {
            return error(
                409,
                "usage",
                "Wait for the copy or comparison to finish, or cancel it first",
            );
        }
        let result = match (method, route) {
            ("GET", "/api/status") => Ok(self.status()),
            ("GET", "/api/dashboard") => self.dashboard(),
            ("POST", "/api/preview") => parse::<Ids>(body).and_then(|i| self.desktop(&i.ids, true)),
            ("POST", "/api/reveal") => parse::<Ids>(body).and_then(|i| self.desktop(&i.ids, false)),
            ("POST", "/api/duplicates/scan") => self.duplicates_scan(body),
            ("POST", "/api/duplicates/remove") => self.duplicates_remove(body),
            ("POST", "/api/archive/copy") => self.archive_copy(body),
            ("POST", "/api/archive/trash") => self.archive_trash(body),
            ("GET", "/api/operations/status") => Ok(self.operation_status()),
            ("GET", "/api/operations/result") => {
                self.operation_result(query(path, "id").as_deref())
            }
            ("POST", "/api/operations/cancel") => self.operation_cancel(body),
            ("GET", "/api/insights") => self.insights(),
            ("POST", "/api/preferences") => self.preferences(body),
            ("POST", "/api/alerts") => self.alerts(body),
            ("POST", "/api/scan/start") => {
                parse::<ScanRequest>(body).map(|request| self.start_scan(&request.roots))
            }
            ("POST", "/api/scan/cancel") => parse::<Empty>(body).map(|_| self.cancel_scan()),
            ("GET", "/api/scan") => self.scan(query(path, "filter")),
            ("GET", "/api/explore") => self.explore(
                query(path, "path"),
                query(path, "files_only").as_deref() == Some("true"),
            ),
            ("POST", "/api/suggest") => {
                parse::<Suggest>(body).and_then(|s| self.suggest(s.consent))
            }
            ("POST", "/api/remove") => parse::<Ids>(body).and_then(|i| self.remove(&i.ids)),
            ("GET", "/api/pending") => self.pending(),
            ("POST", "/api/pending/approve") => {
                parse::<Ids>(body).and_then(|i| self.approve(&i.ids))
            }
            ("POST", "/api/pending/reject") => {
                parse::<Reject>(body).and_then(|r| self.reject(&r.ids, r.remember))
            }
            ("GET", "/api/history") => self.history(),
            ("POST", "/api/restore") => {
                parse::<Restore>(body).and_then(|r| self.restore(r.op_id.as_deref()))
            }
            _ if ROUTES.iter().any(|(_, p)| *p == route) => {
                Err(error(405, "usage", "wrong method for this path"))
            }
            _ => Err(error(404, "not_found", "no such API")),
        };
        result.unwrap_or_else(|reply| reply)
    }

    fn status(&self) -> Reply {
        self.with_state(|s| {
            let progress = s.job.as_ref().map(|j| {
                json!({
                    "files": j.progress.files.load(Ordering::Relaxed),
                    "dirs": j.progress.dirs.load(Ordering::Relaxed),
                    "bytes": j.progress.bytes.load(Ordering::Relaxed),
                })
            });
            (
                200,
                json!({
                    "home": self.env.home,
                    "platform":self.env.platform,
                    "scanning": s.job.is_some(),
                    "progress": progress,
                    "has_scan": s.scan.is_some(),
                    "started": s.started,
                    "roots":s.roots,
                }),
            )
        })
    }

    fn dashboard(&self) -> Result<Reply, Reply> {
        let session = self.session()?;
        let report = self.with_state(|s| s.scan.as_ref().map(|(report, _)| report.clone()));
        let dashboard = raccoon_core::dashboard::Dashboard::read(&session, report.as_ref(), now())
            .map_err(|e| internal(&e))?;
        Ok((200, json!(dashboard)))
    }

    fn desktop(&self, ids: &[String], preview: bool) -> Result<Reply, Reply> {
        if ids.len() != 1 {
            return Err(error(400, "usage", "Choose one item"));
        }
        let item = self
            .with_state(|s| {
                s.scan
                    .as_ref()
                    .and_then(|(scan, _)| scan.items.iter().find(|i| i.id == ids[0]).cloned())
            })
            .ok_or_else(|| error(409, "usage", "Scan again before opening this item"))?;
        let session = self.session()?;
        if preview {
            if !item.category.is_personal()
                || !raccoon_core::personal::in_scope(&session.env, &item.path)
            {
                return Err(error(400, "usage", "Choose a personal media file or PDF"));
            }
            raccoon_core::desktop::preview(&item.path, &item.identity).map_err(|e| internal(&e))?;
        } else {
            raccoon_core::desktop::reveal(&item.path, &item.identity).map_err(|e| internal(&e))?;
        }
        Ok((200, json!({"opened":true})))
    }

    /// Starts a full scan in the background; the page polls `status`.
    fn scan_roots(&self, raw_roots: &[String]) -> Result<Vec<PathBuf>, Reply> {
        if raw_roots.len() > 32 {
            return Err(error(400, "usage", "Choose at most 32 folders"));
        }
        let mut roots = Vec::new();
        for raw in raw_roots {
            let root = self.resolve(raw)?;
            if !root.starts_with(&self.env.home) {
                return Err(error(
                    400,
                    "usage",
                    "Choose a folder inside home. Use Explore to inspect external drives",
                ));
            }
            if let Err(e) = raccoon_core::explore::validate_directory(&root, None) {
                return Err(error(400, "usage", &e.to_string()));
            }
            if !roots.contains(&root) {
                roots.push(root);
            }
        }
        Ok(roots)
    }

    fn start_scan(&self, raw_roots: &[String]) -> Reply {
        let roots = match self.scan_roots(raw_roots) {
            Ok(roots) => roots,
            Err(reply) => return reply,
        };
        let session = match self.session() {
            Ok(s) => s,
            Err(reply) => return reply,
        };
        let job = Job {
            progress: Arc::default(),
            cancel: Arc::default(),
        };
        let generation = self.with_state(|s| {
            if s.job.is_some() {
                return None;
            }
            s.job = Some(job.clone());
            s.started = true;
            Some(s.generation)
        });
        let Some(generation) = generation else {
            return (
                202,
                json!({ "started": false, "reason": "a scan is already running" }),
            );
        };
        let state = Arc::clone(&self.state);
        let docker = self.docker.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            let host = std::env::var("DOCKER_HOST").ok();
            let probe_cancel = Arc::clone(&job.cancel);
            let (report, usage) = raccoon_core::docker::alongside(
                roots.is_empty().then_some(|| {
                    raccoon_core::docker::usage_with(&docker, host.as_deref(), &probe_cancel)
                }),
                || {
                    session.scan(&ScanOptions {
                        roots: roots.clone(),
                        cancel: Arc::clone(&job.cancel),
                        progress: Arc::clone(&job.progress),
                        ..ScanOptions::default()
                    })
                },
            );
            let mut s = state.lock().unwrap_or_else(PoisonError::into_inner);
            s.job = None;
            // A cancelled scan has wrong sizes and missing items, and one
            // that started before a removal describes a disk that is gone;
            // neither replaces what the page shows.
            let cancelled = report.cancelled || job.cancel.load(Ordering::Relaxed);
            if !cancelled && s.generation == generation {
                s.roots = roots;
                // History failures do not discard a valid scan. The insights
                // endpoint reports unreadable state rather than inventing data.
                if let Err(e) = raccoon_core::insights::History::record(&session, &report, now()) {
                    eprintln!("could not save usage history: {e}");
                }
                s.scan = Some((report, usage));
            }
        });
        if let Err(e) = spawned {
            self.with_state(|s| s.job = None);
            return error(503, "error", &format!("cannot start the scan: {e}"));
        }
        (202, json!({ "started": true }))
    }

    fn cancel_scan(&self) -> Reply {
        self.with_state(|s| {
            if let Some(job) = &s.job {
                job.cancel.store(true, Ordering::Relaxed);
            }
        });
        (200, json!({ "cancelled": true }))
    }

    /// The last scan (`null` before the first), with how each item would
    /// be removed.
    fn scan(&self, text: Option<String>) -> Result<Reply, Reply> {
        let session = self.session()?;
        let filter = raccoon_core::filter::Filter::parse(text.unwrap_or_default(), now())
            .map_err(|message| error(400, "usage", &message))?
            .in_home(&session.env.home);
        let policy = session.policy().map_err(|e| internal(&e))?;
        self.with_state(|s| {
            let Some((report, docker)) = &s.scan else {
                return Ok((200, json!({ "scan": null })));
            };
            let mut report = report.clone();
            report.retain_filter(&filter);
            let doc = ScanDocument::new(
                &report,
                &policy,
                now(),
                if filter.text.trim().is_empty() {
                    docker.clone()
                } else {
                    None
                },
            );
            let modes: BTreeMap<&str, RemoveMode> = report
                .items
                .iter()
                .map(|i| (i.id.as_str(), session.config.remove_mode_for(i)))
                .collect();
            let (status, scan) = document("scan", &doc);
            Ok((status, json!({ "scan": scan, "remove_modes": modes })))
        })
    }

    fn explore(&self, path: Option<String>, files_only: bool) -> Result<Reply, Reply> {
        let dir = match path {
            Some(p) => self.resolve(&p)?,
            None => self.env.home.clone(),
        };
        let cancel = AtomicBool::new(false);
        let measured = if files_only {
            ExploreDocument::measure_files(&dir, None, EXPLORE_LIMIT, &cancel)
        } else {
            ExploreDocument::measure(&dir, EXPLORE_LIMIT, &cancel).map(|doc| (doc, false))
        };
        let (doc, incomplete) = measured
            .map_err(|e| error(500, "error", &format!("cannot read {}: {e}", dir.display())))?;
        let (status, value) = document("explore", &doc);
        Ok((if incomplete { 206 } else { status }, value))
    }

    /// Advice from the configured backend. A remote backend needs the
    /// user's consent for this request; the page shows what is sent.
    fn suggest(&self, consent: bool) -> Result<Reply, Reply> {
        let session = self.session()?;
        let advisor =
            (self.advisor)(&session.config.ai).map_err(|e| error(409, e.code(), &e.to_string()))?;
        if let raccoon_ai::Availability::Unavailable(reason) = advisor.availability() {
            let e = raccoon_ai::AiError::Unavailable {
                backend: advisor.name(),
                reason,
            };
            return Err(error(409, e.code(), &e.to_string()));
        }
        let items = self
            .with_state(|s| s.scan.as_ref().map(|(r, _)| r.items.clone()))
            .ok_or_else(|| error(409, "no_scan", "scan first"))?;
        let at = now();
        let policy = session.policy().map_err(|e| internal(&e))?;
        let decided = policy.decide_all(&items, at);
        let candidates = raccoon_ai::candidates(&decided);
        let count = candidates.len().min(advisor.max_items());
        if count > 0 && advisor.remote() && !consent {
            return Ok((
                409,
                json!({
                    "needs_consent": {
                        "backend": advisor.name(),
                        "provider": advisor.provider(),
                        "items": count,
                        "sends": raccoon_ai::payload(session.config.ai.send_paths),
                    }
                }),
            ));
        }
        let answer = if candidates.is_empty() {
            None
        } else {
            Some(
                raccoon_ai::suggest(
                    advisor.as_ref(),
                    &self.env,
                    &candidates,
                    session.config.ai.send_paths,
                    at,
                    &AtomicBool::new(false),
                )
                .map_err(|e| error(502, e.code(), &e.to_string()))?,
            )
        };
        let doc = raccoon_ai::SuggestDocument::new(advisor.as_ref(), &decided, answer.as_ref());
        Ok(document("suggest", &doc))
    }

    /// Removes items of the last scan, as the human, after the page's
    /// confirmation. Every item is checked again before removal.
    fn remove(&self, ids: &[String]) -> Result<Reply, Reply> {
        if ids.is_empty() {
            return Err(error(400, "usage", "nothing selected"));
        }
        let session = self.session()?;
        let policy = session.policy().map_err(|e| internal(&e))?;
        let at = now();
        let plan = self.with_state(|s| {
            let (report, _) = s
                .scan
                .as_ref()
                .ok_or_else(|| error(409, "no_scan", "scan first"))?;
            Plan::build(
                &self.env,
                &session.config,
                &policy,
                &report.items,
                &Selection::Ids(ids.to_vec()),
                at,
            )
            .map_err(|e| session_error(&SessionError::Plan(e)))
        })?;
        let report = session.apply(&plan, &Actor::Human, false, at);
        // Whatever happened, the disk may have changed; the page scans again.
        self.invalidate();
        let report = report.map_err(|e| session_error(&e))?;
        Ok(document("apply", &report.document()))
    }

    /// The queue, with how each item would be removed if approved.
    fn pending(&self) -> Result<Reply, Reply> {
        let session = self.session()?;
        let queue = session
            .pending()
            .load()
            .map_err(|e| error(500, "error", &format!("pending queue: {e}")))?;
        let modes: BTreeMap<&str, RemoveMode> = queue
            .entries
            .iter()
            .map(|e| (e.item.id.as_str(), session.config.remove_mode_for(&e.item)))
            .collect();
        let (status, pending) = document("pending", &queue);
        Ok((status, json!({ "pending": pending, "remove_modes": modes })))
    }

    fn approve(&self, ids: &[String]) -> Result<Reply, Reply> {
        let mut session = self.session()?;
        let report = session.approve_pending(ids, false, &Actor::Human, now());
        self.invalidate();
        let report = report.map_err(|e| session_error(&e))?;
        Ok(document("pending_approve", &report))
    }

    fn reject(&self, ids: &[String], remember: bool) -> Result<Reply, Reply> {
        let mut session = self.session()?;
        let rejected = session
            .reject_pending(ids, remember, &Actor::Human)
            .map_err(|e| session_error(&e))?;
        Ok(document("pending_reject", &json!({ "rejected": rejected })))
    }

    fn history(&self) -> Result<Reply, Reply> {
        let doc = HistoryDocument::read(&self.session()?.journal(), HISTORY_LIMIT)
            .map_err(|e| error(500, "error", &format!("journal: {e}")))?;
        Ok(document("history", &doc))
    }

    fn restore(&self, op_id: Option<&str>) -> Result<Reply, Reply> {
        let report = self.session()?.restore(op_id, &Actor::Human, now());
        self.invalidate();
        let report = report.map_err(|e| session_error(&e))?;
        Ok(document("restore", &report))
    }
}
