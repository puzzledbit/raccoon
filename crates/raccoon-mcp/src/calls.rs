//! What each tool does, independent of the MCP transport, so it can be
//! tested directly.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use raccoon_core::document::{ExplainDocument, ExploreDocument, HistoryDocument, ScanDocument};
use raccoon_core::exec::Actor;
use raccoon_core::plan::{Plan, Selection};
use raccoon_core::scan::{ScanOptions, ScanReport};
use raccoon_core::session::{SessionError, Totals};
use raccoon_core::size::Progress;
use raccoon_core::util::now;
use raccoon_core::{Env, Session};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// A failed call, reported as a `raccoon.v1` error document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolError {
    pub code: &'static str,
    pub message: String,
}

impl ToolError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn document(&self) -> Value {
        raccoon_core::schema::error(self.code, &self.message)
    }
}

impl From<SessionError> for ToolError {
    fn from(e: SessionError) -> Self {
        let code = match &e {
            SessionError::NotHuman(_) => "not_human",
            SessionError::UnknownPending(_) => "not_found",
            SessionError::Plan(_) => "usage",
            _ => "error",
        };
        Self::new(code, e.to_string())
    }
}

impl From<raccoon_core::config::ConfigError> for ToolError {
    fn from(e: raccoon_core::config::ConfigError) -> Self {
        Self::new(
            "error",
            format!("{e}; the user must fix their raccoon config"),
        )
    }
}

impl From<raccoon_core::document::ExplainError> for ToolError {
    fn from(e: raccoon_core::document::ExplainError) -> Self {
        Self::new("error", e.to_string())
    }
}

impl From<raccoon_ai::AiError> for ToolError {
    fn from(e: raccoon_ai::AiError) -> Self {
        Self::new(e.code(), e.to_string())
    }
}

pub type Result<T = Value> = std::result::Result<T, ToolError>;

/// `body` as a `raccoon.v1` document of `kind`.
pub fn document(kind: &str, body: &impl Serialize) -> Result {
    // Fails, for example, on a path that is not UTF-8 (possible on Linux).
    raccoon_core::schema::wrap(kind, body)
        .map_err(|e| ToolError::new("error", format!("cannot report the result: {e}")))
}

// -------------------------------------------------------------- inputs ----

/// For tools without arguments: anything passed is an error, not ignored.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NoArgs {}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanInput {
    /// Path/size/age/extension filter, or kind:screenshots, kind:screen-recordings, kind:old-downloads, kind:recent-downloads.
    pub filter: Option<String>,
    /// Folders to scan instead of the default locations: absolute paths
    /// or `~/…`.
    #[serde(default)]
    pub roots: Vec<String>,
    /// Ignore items smaller than this many bytes (default 1 MiB).
    pub min_size: Option<u64>,
    /// Only use these rule ids; see `list_rules`.
    #[serde(default)]
    pub rules: Vec<String>,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExploreInput {
    /// Folder to measure: an absolute path or `~/…` (default: home).
    pub path: Option<String>,
    /// Largest entries to return (default 20, at most 500).
    pub limit: Option<usize>,
    /// Recursively rank regular files instead of listing immediate entries.
    #[serde(default)]
    pub files_only: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Select {
    /// Only items the policy removes without asking.
    #[default]
    Auto,
    /// Also items that need a human; applying queues them for approval.
    All,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlanInput {
    /// Which items of the last scan to include (default `auto`).
    #[serde(default)]
    pub select: Select,
    /// Exact item ids from the last scan; overrides `select`. A group id
    /// (`item.group.id`) stands for its members the policy does not refuse.
    #[serde(default)]
    pub ids: Vec<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ApplyInput {
    /// The `plan.id` returned by `create_plan` in this session.
    pub plan_id: String,
    /// Report what would happen without removing or queueing anything.
    #[serde(default)]
    pub dry_run: bool,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ExplainInput {
    /// The folder to explain: an absolute path or `~/…`.
    pub path: String,
}

#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HistoryInput {
    /// Most recent operations to return (default 20, at most 500).
    pub limit: Option<usize>,
}

const DEFAULT_MIN_SIZE: u64 = 1024 * 1024;
const MAX_LIMIT: usize = 500;
/// Live plans kept per process; making more evicts the oldest.
pub(crate) const MAX_PLANS: usize = 64;

// --------------------------------------------------------------- calls ----

#[derive(Debug, Default)]
struct State {
    /// The latest completed scan; `suggest` and `create_plan` work from
    /// it. A real apply clears it, since its items may be gone.
    scan: Option<ScanReport>,
    /// Plans made by `create_plan`, with when they were made.
    plans: HashMap<String, (Plan, Instant)>,
    /// Plans a real apply used up, so a repeat gets a clear answer.
    used: HashSet<String>,
    /// Plans being applied right now; a failed apply puts its plan back.
    busy: HashSet<String>,
}

/// The tools of one server process.
#[derive(Debug)]
pub struct Calls {
    env: Env,
    ttl: Duration,
    state: Mutex<State>,
    /// The docker program a full scan asks; tests replace it.
    docker: PathBuf,
}

pub(crate) struct PlanReservation<'a> {
    calls: &'a Calls,
    entry: Option<(Plan, Instant)>,
}

impl PlanReservation<'_> {
    #[cfg(test)]
    pub(crate) fn made(&self) -> Instant {
        self.entry.as_ref().expect("active reservation").1
    }

    fn consume(mut self) {
        let (plan, made) = self.entry.take().expect("active reservation");
        self.calls.finish_plan(plan, made, true);
    }
}

impl Drop for PlanReservation<'_> {
    fn drop(&mut self) {
        if let Some((plan, made)) = self.entry.take() {
            self.calls.finish_plan(plan, made, false);
        }
    }
}

impl Calls {
    pub fn new(env: Env, ttl: Duration) -> Self {
        Self {
            env,
            ttl,
            state: Mutex::default(),
            docker: PathBuf::from("docker"),
        }
    }

    #[cfg(test)]
    pub fn with_docker(mut self, program: PathBuf) -> Self {
        self.docker = program;
        self
    }

    fn with_state<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        // Every update leaves the state consistent, so a panic in another
        // call does not make it unusable.
        f(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The config is reloaded per call, so edits apply without a restart.
    fn session(&self) -> Result<Session> {
        Ok(Session::load(self.env.clone())?)
    }

    fn resolve(&self, raw: &str) -> Result<PathBuf> {
        self.env.resolve(raw).map_err(|e| match e {
            raccoon_core::env::ResolveError::Relative(_) => ToolError::new("usage", e.to_string()),
            raccoon_core::env::ResolveError::Missing { .. } => {
                ToolError::new("not_found", e.to_string())
            }
        })
    }

    fn last_scan<T>(&self, f: impl FnOnce(&ScanReport) -> T) -> Result<T> {
        self.with_state(|s| s.scan.as_ref().map(f))
            .ok_or_else(|| ToolError::new("no_scan", "call scan first"))
    }

    fn fresh(&self, plan: &Plan, made: Instant) -> bool {
        within_ttl(plan.created_at, made.elapsed(), self.ttl, now())
    }

    pub fn scan(&self, input: ScanInput, cancel: Arc<AtomicBool>) -> Result {
        let session = self.session()?;
        let filter = raccoon_core::filter::Filter::parse(input.filter.unwrap_or_default(), now())
            .map_err(|message| ToolError::new("usage", message))?
            .in_home(&session.env.home);
        let full =
            input.roots.is_empty() && input.rules.is_empty() && filter.text.trim().is_empty();
        let roots = input
            .roots
            .iter()
            .map(|r| self.resolve(r))
            .collect::<Result<Vec<_>>>()?;
        let rules =
            (!input.rules.is_empty()).then(|| input.rules.into_iter().collect::<HashSet<_>>());
        if let Some(id) = rules
            .iter()
            .flatten()
            .find(|id| session.catalog.get(id).is_none())
        {
            return Err(ToolError::new(
                "usage",
                format!("unknown rule {id:?}; see list_rules"),
            ));
        }
        // Docker is not a path, so only a full scan reports it; it is
        // asked while the walk runs.
        let host = std::env::var("DOCKER_HOST").ok();
        let probe_cancel = Arc::clone(&cancel);
        let (mut report, docker) = raccoon_core::docker::alongside(
            full.then_some(|| {
                raccoon_core::docker::usage_with(&self.docker, host.as_deref(), &probe_cancel)
            }),
            || {
                session.scan(&ScanOptions {
                    roots,
                    min_bytes: input.min_size.unwrap_or(DEFAULT_MIN_SIZE),
                    rules,
                    cancel,
                    progress: Arc::new(Progress::default()),
                })
            },
        );
        report.retain_filter(&filter);
        if report.cancelled {
            // A partial scan has wrong sizes and missing items; never plan
            // from it.
            return Err(ToolError::new("cancelled", "the scan was cancelled"));
        }
        let doc = document(
            "scan",
            &ScanDocument::new(&report, &session.policy()?, now(), docker),
        )?;
        self.with_state(|s| s.scan = Some(report));
        Ok(doc)
    }

    pub fn list_rules(&self) -> Result {
        let session = self.session()?;
        document("rules", &json!({ "rules": session.catalog.rules() }))
    }

    pub fn explore(&self, input: &ExploreInput, cancel: &AtomicBool) -> Result {
        let dir = match &input.path {
            Some(p) => self.resolve(p)?,
            None => self.env.home.clone(),
        };
        let limit = input.limit.unwrap_or(20).min(MAX_LIMIT);
        let measured = if input.files_only {
            ExploreDocument::measure_files(&dir, None, limit, cancel)
        } else {
            ExploreDocument::measure(&dir, limit, cancel).map(|doc| (doc, false))
        };
        let (doc, incomplete) = measured
            .map_err(|e| ToolError::new("error", format!("cannot read {}: {e}", dir.display())))?;
        if incomplete {
            return Err(ToolError::new(
                "partial",
                "some files could not be measured",
            ));
        }
        document("explore", &doc)
    }

    /// Advice from the configured backend only: an agent's call is not the
    /// user's consent to send paths to a different service.
    pub fn suggest(&self, cancel: &AtomicBool) -> Result {
        let session = self.session()?;
        let advisor = raccoon_ai::advisor_for(&session.config.ai, None)?;
        let items = self.last_scan(|r| r.items.clone())?;
        let at = now();
        let decided = session.policy()?.decide_all(&items, at);
        let candidates = raccoon_ai::candidates(&decided);
        let answer = if candidates.is_empty() {
            None
        } else {
            Some(raccoon_ai::suggest(
                advisor.as_ref(),
                &self.env,
                &candidates,
                session.config.ai.send_paths,
                at,
                cancel,
            )?)
        };
        let doc = raccoon_ai::SuggestDocument::new(advisor.as_ref(), &decided, answer.as_ref());
        document("suggest", &doc)
    }

    pub fn create_plan(&self, input: PlanInput) -> Result {
        let session = self.session()?;
        let policy = session.policy()?;
        let selection = if input.ids.is_empty() {
            match input.select {
                Select::Auto => Selection::Auto,
                Select::All => Selection::All,
            }
        } else {
            Selection::Ids(input.ids)
        };
        let at = now();
        let (plan, totals) = self.last_scan(|r| {
            let plan = Plan::build(
                &self.env,
                &session.config,
                &policy,
                &r.items,
                &selection,
                at,
            );
            (plan, Totals::of(&policy.decide_all(&r.items, at)))
        })?;
        let plan = plan.map_err(SessionError::from)?;
        let doc = document(
            "plan",
            &json!({ "plan": plan, "scan_totals": totals, "ttl_seconds": self.ttl.as_secs() }),
        )?;
        self.with_state(|s| {
            s.plans.retain(|_, (p, made)| self.fresh(p, *made));
            let capacity = MAX_PLANS - s.busy.len();
            if capacity == 0 {
                return Err(ToolError::new(
                    "plan_busy",
                    "all plan slots are in use; retry after an apply finishes",
                ));
            }
            make_room(&mut s.plans, capacity);
            s.plans.insert(plan.id.clone(), (plan, Instant::now()));
            Ok(())
        })?;
        Ok(doc)
    }

    /// Applies a plan this process made, as the agent `client`. A real run
    /// that succeeds uses the plan up, so a second call cannot repeat it; one
    /// that fails (a broken config, a journal write error) leaves it for a
    /// retry with its original expiry. An apply may have already changed
    /// some items before failing, so the retry checks every item again.
    pub fn apply_plan(&self, input: &ApplyInput, client: &str) -> Result {
        let apply = |plan: &Plan| {
            self.session()?
                .apply(plan, &Actor::agent(client), input.dry_run, now())
                .map_err(ToolError::from)
        };
        let report = if input.dry_run {
            let (plan, _) = self.take_plan(input)?;
            apply(&plan)?
        } else {
            let reservation = self.reserve_plan(input)?;
            let (plan, _) = reservation.entry.as_ref().expect("active reservation");
            let report = apply(plan)?;
            reservation.consume();
            report
        };
        document("apply", &report.document())
    }

    fn reserve_plan(&self, input: &ApplyInput) -> Result<PlanReservation<'_>> {
        let (plan, made) = self.take_plan(input)?;
        Ok(PlanReservation {
            calls: self,
            entry: Some((plan, made.expect("real apply"))),
        })
    }

    /// Looks the plan up for an apply. A real run takes it out and marks it
    /// busy (`made` is `Some`); a dry run leaves it in place.
    fn take_plan(&self, input: &ApplyInput) -> Result<(Plan, Option<Instant>)> {
        let id = &input.plan_id;
        self.with_state(|s| {
            let Some((plan, made)) = s.plans.get(id) else {
                return Err(if s.busy.contains(id) {
                    ToolError::new(
                        "plan_busy",
                        format!("plan {id} is being applied; wait for that call to finish"),
                    )
                } else if s.used.contains(id) {
                    ToolError::new(
                        "plan_used",
                        format!(
                            "plan {id} was already applied; call scan and create_plan for a new one"
                        ),
                    )
                } else {
                    ToolError::new(
                        "not_found",
                        format!("no plan {id:?} in this session; call create_plan"),
                    )
                });
            };
            if !self.fresh(plan, *made) {
                s.plans.remove(id);
                return Err(ToolError::new(
                    "plan_expired",
                    format!(
                        "plan {id} is older than {} s; call scan and create_plan again",
                        self.ttl.as_secs()
                    ),
                ));
            }
            if input.dry_run {
                return Ok((plan.clone(), None));
            }
            s.busy.insert(id.clone());
            // Its items may be gone now; a new plan needs a new scan.
            s.scan = None;
            let (plan, made) = s.plans.remove(id).expect("found above");
            Ok((plan, Some(made)))
        })
    }

    /// Ends a real apply: a success uses the plan up, a failure puts it back
    /// with its original age so the agent can retry within the TTL.
    fn finish_plan(&self, plan: Plan, made: Instant, ok: bool) {
        self.with_state(|s| {
            s.busy.remove(&plan.id);
            if ok {
                s.used.insert(plan.id.clone());
            } else {
                s.plans.insert(plan.id.clone(), (plan, made));
            }
        });
    }

    /// Test hook: starts a real apply without finishing it.
    #[cfg(test)]
    pub fn begin_apply(&self, plan_id: &str) -> PlanReservation<'_> {
        let input = ApplyInput {
            plan_id: plan_id.to_owned(),
            dry_run: false,
        };
        self.reserve_plan(&input).unwrap()
    }

    pub fn list_pending(&self) -> Result {
        let queue = self
            .session()?
            .pending()
            .load()
            .map_err(|e| ToolError::new("error", format!("pending queue: {e}")))?;
        document("pending", &queue)
    }

    pub fn explain_policy(&self, input: &ExplainInput, cancel: &AtomicBool) -> Result {
        let session = self.session()?;
        let path = self.resolve(&input.path)?;
        document(
            "explain",
            &ExplainDocument::new(&session, &path, now(), cancel)?,
        )
    }

    pub fn history(&self, input: &HistoryInput) -> Result {
        let limit = input.limit.unwrap_or(20).min(MAX_LIMIT);
        let doc = HistoryDocument::read(&self.session()?.journal(), limit)
            .map_err(|e| ToolError::new("error", format!("journal: {e}")))?;
        document("history", &doc)
    }
}

/// Drops the oldest entries until one more fits within `max`.
pub fn make_room<T>(entries: &mut HashMap<String, (T, Instant)>, max: usize) {
    while entries.len() >= max {
        let Some(oldest) = entries
            .iter()
            .min_by_key(|(_, (_, made))| *made)
            .map(|(id, _)| id.clone())
        else {
            return;
        };
        entries.remove(&oldest);
    }
}

/// Whether a plan is still within `ttl`, by both the process clock (`age`
/// since it was made) and the wall clock (`created_at` against `now`). The
/// process clock stops while the machine sleeps, so both must agree.
pub fn within_ttl(created_at: i64, age: Duration, ttl: Duration, now: i64) -> bool {
    let wall_age = u64::try_from(now.saturating_sub(created_at)).unwrap_or(u64::MAX);
    age < ttl && Duration::from_secs(wall_age) < ttl
}

/// The agent name recorded in the journal and pending queue, from the
/// client's self-reported name: characters outside the allowed set become
/// `-`, at most 32 kept, `mcp` if nothing is left.
pub fn client_name(raw: Option<&str>) -> String {
    let mut cleaned = String::new();
    for c in raw.unwrap_or_default().chars() {
        let c = if raccoon_core::journal::is_client_char(c) {
            c
        } else {
            '-'
        };
        // Collapse runs of replaced characters.
        if !(c == '-' && cleaned.ends_with('-')) {
            cleaned.push(c);
        }
    }
    let cleaned: String = cleaned
        .trim_matches('-')
        .chars()
        .take(raccoon_core::journal::MAX_CLIENT_LEN)
        .collect();
    let cleaned = cleaned.trim_end_matches('-');
    if cleaned.is_empty() {
        "mcp".to_owned()
    } else {
        cleaned.to_owned()
    }
}
