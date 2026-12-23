//! TUI state and input handling, independent of the terminal so it can be
//! driven by tests.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use raccoon_ai::{Advisor, AiError, SuggestReport};
use raccoon_core::config::AiConfig;

use crate::explore_view::ExploreState;
use raccoon_core::Session;
use raccoon_core::config::{Action, RemoveMode};
use raccoon_core::exec::Actor;
use raccoon_core::group;
use raccoon_core::journal::{Operation, Outcome, OutcomeKind, operations};
use raccoon_core::pending::PendingEntry;
use raccoon_core::plan::{Plan, Selection};
use raccoon_core::policy::Decision;
use raccoon_core::restore::RestoreOutcome;
use raccoon_core::rules::Category;
use raccoon_core::scan::{Item, ScanReport};
use raccoon_core::size::Progress;
use raccoon_core::util::human_bytes;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum View {
    Clean,
    Explore,
    Pending,
    History,
    Duplicates,
}

impl View {
    pub const ALL: [Self; 5] = [
        Self::Clean,
        Self::Explore,
        Self::Pending,
        Self::History,
        Self::Duplicates,
    ];

    pub const fn title(self) -> &'static str {
        match self {
            Self::Clean => "Clean",
            Self::Explore => "Explore",
            Self::Pending => "Pending",
            Self::History => "History",
            Self::Duplicates => "Duplicates",
        }
    }
}

/// Which pane of the Clean view has focus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pane {
    Categories,
    Items,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Size,
    Age,
    Risk,
}

impl Sort {
    const fn next(self) -> Self {
        match self {
            Self::Size => Self::Age,
            Self::Age => Self::Risk,
            Self::Risk => Self::Size,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Age => "age",
            Self::Risk => "risk",
        }
    }
}

/// A scanned item with the policy's verdict.
#[derive(Debug, Clone)]
pub struct Row {
    pub item: Item,
    pub action: Action,
    pub reason: String,
}

/// A group of items shown as one row (see `raccoon_core::group`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupRow {
    pub id: String,
    pub root: PathBuf,
    /// Indexes into `rows` of the visible members, largest first.
    pub members: Vec<usize>,
}

/// One line of the item pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Line {
    Item(usize),
    /// Index into `App::groups`.
    Group(usize),
    /// A member of an expanded group: indexes into `rows` and `groups`.
    Member(usize, usize),
}

/// A destructive operation waiting for the human to press `y`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    Remove(Vec<String>),
    Approve(Vec<String>),
    Reject(Vec<String>),
    Restore(String),
    ForgetHistory(Option<String>),
    TrashCopies(Vec<raccoon_core::workflows::CopyProof>),
}

/// What pressing `y` in a confirmation does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnYes {
    /// A destructive operation.
    Run(Op),
    /// Send item metadata to a remote AI model (not destructive).
    AskAi,
}

/// One line of a dialog. Item lines are laid out by the renderer so paths
/// can be shortened to the dialog width.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DialogLine {
    Text(String),
    /// Emphasized: the heading of a group of items.
    Heading(String),
    Item {
        bytes: u64,
        path: String,
        note: String,
    },
}

#[derive(Debug, Clone)]
pub struct Confirm {
    pub title: String,
    pub lines: Vec<DialogLine>,
    pub on_yes: OnYes,
}

impl Confirm {
    pub fn destructive(&self) -> bool {
        matches!(self.on_yes, OnYes::Run(_))
    }
}

#[derive(Debug, Clone)]
pub enum Modal {
    Help,
    FullPath {
        path: PathBuf,
        offset: usize,
    },
    HelpSearch(String),
    Location {
        text: String,
        choices: Vec<(bool, PathBuf)>,
        cursor: usize,
    },
    Filter(String),
    ExploreFilter {
        text: String,
        original: crate::explore_view::Filter,
        selected: Option<PathBuf>,
        error: Option<String>,
    },
    Confirm(Confirm),
    Notice {
        title: String,
        lines: Vec<DialogLine>,
    },
}

/// Work the event loop must do on behalf of the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    None,
    Quit,
    Scan,
    CancelScan,
    Explore(PathBuf),
    CopyPath(PathBuf),
    CopyDuplicateExport(String),
    RevealPath(PathBuf),
    JumpPath(PathBuf),
    VolumeUsage(PathBuf),
    PreviewPath(PathBuf, raccoon_core::scan::Identity),
    /// The human confirmed an operation; the loop shows "Working…" and then
    /// calls [`App::run`].
    Run(Op),
    /// Start an AI request: the loop calls [`App::start_ai`] and runs the job
    /// on a worker thread.
    AskAi,
    CancelAi,
}

/// Builds the advisor from the config; replaceable in tests.
pub type AdvisorFactory = fn(&AiConfig) -> Result<Box<dyn Advisor>, AiError>;

fn configured_advisor(config: &AiConfig) -> Result<Box<dyn Advisor>, AiError> {
    raccoon_ai::advisor_for(config, None)
}

/// An AI request in flight.
#[derive(Debug, Clone)]
pub struct Asking {
    pub backend: &'static str,
    pub items: usize,
    pub started: Instant,
}

/// Everything an AI request needs, detached from the app so it can run on
/// a worker thread.
pub struct AiJob {
    advisor: Box<dyn Advisor>,
    env: raccoon_core::Env,
    items: Vec<Item>,
    send_paths: raccoon_core::config::SendPaths,
    now: i64,
}

impl std::fmt::Debug for AiJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AiJob")
            .field("advisor", &self.advisor.name())
            .field("items", &self.items.len())
            .finish_non_exhaustive()
    }
}

impl AiJob {
    pub fn run(self, cancel: &AtomicBool) -> Result<SuggestReport, AiError> {
        let items: Vec<&Item> = self.items.iter().collect();
        raccoon_ai::suggest(
            self.advisor.as_ref(),
            &self.env,
            &items,
            self.send_paths,
            self.now,
            cancel,
        )
    }
}

#[derive(Debug, Default)]
pub struct PendingState {
    pub entries: Vec<PendingEntry>,
    /// Whether each entry's path still exists, checked on reload.
    pub present: Vec<bool>,
    pub cursor: usize,
    pub filter: String,
    pub selected: BTreeSet<String>,
}

#[derive(Debug, Default)]
pub struct HistoryState {
    /// Newest first.
    pub ops: Vec<Operation>,
    /// (op id, item id) pairs that were already restored.
    restored: HashSet<(String, String)>,
    pub cursor: usize,
    pub filter: String,
}

impl PendingState {
    pub fn visible(&self) -> Vec<usize> {
        let filter = self.filter.to_lowercase();
        self.entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                filter.is_empty()
                    || entry
                        .item
                        .path
                        .to_string_lossy()
                        .to_lowercase()
                        .contains(&filter)
                    || entry
                        .requested_by
                        .to_string()
                        .to_lowercase()
                        .contains(&filter)
                    || entry.reason.to_lowercase().contains(&filter)
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn reconcile_filter(&mut self) {
        let visible = self.visible();
        let visible_ids: HashSet<_> = visible
            .iter()
            .map(|&index| &self.entries[index].item.id)
            .collect();
        self.selected.retain(|id| visible_ids.contains(id));
        if !visible.contains(&self.cursor) {
            self.cursor = visible.first().copied().unwrap_or(usize::MAX);
        }
    }
}

impl HistoryState {
    pub fn visible(&self) -> Vec<usize> {
        let filter = self.filter.to_lowercase();
        self.ops
            .iter()
            .enumerate()
            .filter(|(_, op)| {
                filter.is_empty()
                    || op.op_id.to_lowercase().contains(&filter)
                    || op.actor.to_string().to_lowercase().contains(&filter)
                    || op
                        .entries
                        .iter()
                        .any(|e| e.path.to_string_lossy().to_lowercase().contains(&filter))
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn reconcile_filter(&mut self) {
        let visible = self.visible();
        if !visible.contains(&self.cursor) {
            self.cursor = visible.first().copied().unwrap_or(usize::MAX);
        }
    }

    /// Trashed entries of `op` that can still be put back.
    pub fn restorable<'a>(&self, op: &'a Operation) -> Vec<&'a raccoon_core::journal::Entry> {
        op.entries
            .iter()
            .filter(|e| {
                matches!(
                    e.outcome,
                    Outcome::Trashed {
                        trash_path: Some(_)
                    }
                )
            })
            .filter(|e| {
                !self
                    .restored
                    .contains(&(op.op_id.clone(), e.item_id.clone()))
            })
            .collect()
    }
}

/// One entry in the category pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CategoryRow {
    pub category: Option<Category>,
    pub count: usize,
    pub bytes: u64,
}

#[derive(Debug)]
pub struct App {
    pub session: Session,
    pub view: View,
    pub keymap: crate::keymap::Keymap,
    pub pane: Pane,
    pub hidden_details: HashSet<View>,
    pub rows: Vec<Row>,
    pub scanning: bool,
    pub docker: Option<raccoon_core::docker::DockerUsage>,
    pub scanned: bool,
    pub warnings: usize,
    /// Selected category; `None` is "All".
    pub category: Option<Category>,
    pub cursor: usize,
    pub selected: BTreeSet<String>,
    /// Ids of the groups whose members are listed.
    pub expanded: HashSet<String>,
    pub filter: String,
    pub sort: Sort,
    pub modal: Option<Modal>,
    /// One-shot message; cleared by the next key press.
    pub status: String,
    pub explore: ExploreState,
    pub pending: PendingState,
    pub history: HistoryState,
    pub duplicates: crate::duplicate_view::DuplicateState,
    /// Clock for decisions and ages; the event loop updates it before each
    /// key, tests set it explicitly.
    pub now: i64,
    /// Counters of the running scan, shared with the scan thread.
    pub progress: Arc<Progress>,
    /// AI advice by item id, and which model gave it. Advice only: it never
    /// changes `Row::action`.
    pub suggestions: std::collections::HashMap<String, raccoon_ai::Suggestion>,
    pub advised_by: Option<&'static str>,
    /// Ids the model was asked about but did not answer.
    pub unanswered: HashSet<String>,
    pub ai_experimental: bool,
    pub asking: Option<Asking>,
    pub advisor_factory: AdvisorFactory,
    // Derived data, recomputed by `refresh` instead of on every frame.
    categories: Vec<CategoryRow>,
    visible: Vec<Line>,
    groups: Vec<GroupRow>,
    decision: Option<Decision>,
}

const ADVICE_STATUS_SUFFIX: &str = "Advice only: ACTION decides.";

fn range_key(key: KeyEvent) -> bool {
    key.modifiers == KeyModifiers::SHIFT && matches!(key.code, KeyCode::Up | KeyCode::Down)
}

impl App {
    pub fn new(session: Session, now: i64) -> Self {
        let mut explore = ExploreState::new(session.env.home.clone());
        explore.locations =
            crate::explore_view::Locations::load(&session.env.state_dir.join("explore-pins.json"));
        let mut app = Self {
            session,
            view: View::Clean,
            keymap: crate::keymap::Keymap::default(),
            pane: Pane::Items,
            hidden_details: HashSet::new(),
            rows: Vec::new(),
            scanning: false,
            docker: None,
            scanned: false,
            warnings: 0,
            category: None,
            cursor: 0,
            selected: BTreeSet::new(),
            expanded: HashSet::new(),
            filter: String::new(),
            sort: Sort::Size,
            modal: None,
            status: String::new(),
            explore,
            duplicates: crate::duplicate_view::DuplicateState::default(),
            pending: PendingState::default(),
            history: HistoryState::default(),
            now,
            progress: Arc::default(),
            suggestions: std::collections::HashMap::new(),
            advised_by: None,
            unanswered: HashSet::new(),
            ai_experimental: false,
            asking: None,
            advisor_factory: configured_advisor,
            categories: Vec::new(),
            visible: Vec::new(),
            groups: Vec::new(),
            decision: None,
        };
        app.reload_pending();
        app.reload_history();
        app.refresh();
        app
    }

    // ---------------------------------------------------------- derived ----

    pub fn categories(&self) -> &[CategoryRow] {
        &self.categories
    }

    /// The lines of the item pane, in display order.
    pub fn visible(&self) -> &[Line] {
        &self.visible
    }

    pub fn groups(&self) -> &[GroupRow] {
        &self.groups
    }

    /// Indexes into `rows` of every item that passes the category and
    /// filter, including members of collapsed groups.
    pub fn visible_items(&self) -> impl Iterator<Item = usize> + '_ {
        self.visible.iter().flat_map(move |line| match *line {
            Line::Item(i) => vec![i],
            Line::Group(g) => self.groups[g].members.clone(),
            Line::Member(..) => Vec::new(),
        })
    }

    pub fn category_index(&self) -> usize {
        self.categories
            .iter()
            .position(|c| c.category == self.category)
            .unwrap_or(0)
    }

    /// The highlighted item; `None` on a group line.
    pub fn current(&self) -> Option<&Row> {
        match self.visible.get(self.cursor)? {
            Line::Item(i) | Line::Member(i, _) => Some(&self.rows[*i]),
            Line::Group(_) => None,
        }
    }

    /// The highlighted group line.
    pub fn current_group(&self) -> Option<&GroupRow> {
        match self.visible.get(self.cursor)? {
            Line::Group(g) => Some(&self.groups[*g]),
            _ => None,
        }
    }

    /// Ids of a group's members that the policy does not refuse.
    pub fn selectable(&self, group: &GroupRow) -> Vec<String> {
        group
            .members
            .iter()
            .map(|&i| &self.rows[i])
            .filter(|r| r.action != Action::Never)
            .map(|r| r.item.id.clone())
            .collect()
    }

    /// The full decision trace for the highlighted item.
    pub fn current_decision(&self) -> Option<&Decision> {
        self.decision.as_ref()
    }

    pub fn selected_bytes(&self) -> u64 {
        self.rows
            .iter()
            .filter(|r| self.selected.contains(&r.item.id))
            .map(|r| r.item.bytes)
            .sum()
    }

    /// Recomputes categories, visible rows and the current decision after
    /// rows, filter, sort, category or cursor changed.
    fn refresh(&mut self) {
        self.categories = self.compute_categories();
        if !self.categories.iter().any(|c| c.category == self.category) {
            self.category = None;
        }
        (self.visible, self.groups) = self.compute_visible();
        self.cursor = self.cursor.min(self.visible.len().saturating_sub(1));
        self.refresh_decision();
    }

    fn refresh_decision(&mut self) {
        self.decision = self.current().and_then(|row| {
            let policy = self.session.policy().ok()?;
            Some(policy.decide(&row.item, self.now))
        });
    }

    fn compute_categories(&self) -> Vec<CategoryRow> {
        let mut by: Vec<CategoryRow> = Vec::new();
        for row in &self.rows {
            match by
                .iter_mut()
                .find(|c| c.category == Some(row.item.category))
            {
                Some(c) => {
                    c.count += 1;
                    c.bytes += row.item.bytes;
                }
                None => by.push(CategoryRow {
                    category: Some(row.item.category),
                    count: 1,
                    bytes: row.item.bytes,
                }),
            }
        }
        by.sort_by_key(|c| std::cmp::Reverse(c.bytes));
        let all = CategoryRow {
            category: None,
            count: self.rows.len(),
            bytes: self.rows.iter().map(|r| r.item.bytes).sum(),
        };
        std::iter::once(all).chain(by).collect()
    }

    fn compute_visible(&self) -> (Vec<Line>, Vec<GroupRow>) {
        let filter = crate::explore_view::Filter::parse(self.filter.clone(), self.now)
            .map(|filter| filter.in_home(&self.session.env.home))
            .unwrap_or_default();
        let shown: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let item = &self.rows[i].item;
                self.category.is_none_or(|c| item.category == c)
                    && (filter.matches_item(item)
                        || item.group.as_ref().is_some_and(|g| {
                            filter.matches(&g.root, true, item.bytes, item.newest_mtime)
                        }))
            })
            .collect();
        // A group shows all its members when any of them matches.
        let matched: HashSet<&str> = shown
            .iter()
            .filter_map(|&i| self.rows[i].item.group.as_ref().map(|g| g.id.as_str()))
            .collect();
        let shown: Vec<usize> = (0..self.rows.len())
            .filter(|&i| {
                let item = &self.rows[i].item;
                shown.binary_search(&i).is_ok()
                    || (self.category.is_none_or(|c| item.category == c)
                        && item
                            .group
                            .as_ref()
                            .is_some_and(|g| matched.contains(g.id.as_str())))
            })
            .collect();

        let mut groups: Vec<GroupRow> = Vec::new();
        let mut units: Vec<Line> = Vec::new();
        for row in group::rows(shown.iter().map(|&i| &self.rows[i].item)) {
            match row {
                group::Row::Single(k) => units.push(Line::Item(shown[k])),
                // A group the filter or a removal left with one item is
                // just that item.
                group::Row::Group { members, .. } if members.len() == 1 => {
                    units.push(Line::Item(shown[members[0]]));
                }
                group::Row::Group { group, members } => {
                    let mut members: Vec<usize> = members.into_iter().map(|k| shown[k]).collect();
                    members.sort_by_key(|&i| std::cmp::Reverse(self.rows[i].item.bytes));
                    units.push(Line::Group(groups.len()));
                    groups.push(GroupRow {
                        id: group.id.clone(),
                        root: group.root.clone(),
                        members,
                    });
                }
            }
        }
        // Sort keys of a line: a group counts as its total size, its newest
        // change and its rule's risk.
        let members = |line: &Line| match *line {
            Line::Item(i) | Line::Member(i, _) => vec![i],
            Line::Group(g) => groups[g].members.clone(),
        };
        let bytes =
            |line: &Line| -> u64 { members(line).iter().map(|&i| self.rows[i].item.bytes).sum() };
        let newest = |line: &Line| {
            members(line)
                .iter()
                .map(|&i| self.rows[i].item.newest_mtime)
                .max()
        };
        let risk = |line: &Line| self.rows[members(line)[0]].item.risk;
        match self.sort {
            Sort::Size => units.sort_by_key(|l| std::cmp::Reverse(bytes(l))),
            Sort::Age => units.sort_by_key(newest),
            Sort::Risk => units.sort_by_key(|l| (risk(l), std::cmp::Reverse(bytes(l)))),
        }
        let mut lines = Vec::with_capacity(units.len());
        for unit in units {
            lines.push(unit);
            if let Line::Group(g) = unit
                && self.expanded.contains(&groups[g].id)
            {
                lines.extend(groups[g].members.iter().map(|&i| Line::Member(i, g)));
            }
        }
        (lines, groups)
    }

    // ------------------------------------------------------------ data ----

    pub fn on_scan_done(&mut self, report: &ScanReport) {
        self.scanning = false;
        self.scanned = true;
        self.warnings = report.warnings.len();
        match self.session.policy() {
            Ok(policy) => {
                self.rows = policy
                    .decide_all(&report.items, self.now)
                    .into_iter()
                    .map(|d| Row {
                        item: d.item.clone(),
                        action: d.action,
                        reason: d.reason,
                    })
                    .collect();
                if self.status.ends_with(ADVICE_STATUS_SUFFIX) {
                    self.status.clear();
                }
                self.suggestions.clear();
                self.unanswered.clear();
                self.advised_by = None;
                self.ai_experimental = false;
            }
            Err(e) => self.status = format!("policy error: {e}"),
        }
        let ids: HashSet<&String> = self.rows.iter().map(|r| &r.item.id).collect();
        self.selected.retain(|id| ids.contains(id));
        self.refresh();
    }

    fn reload_pending(&mut self) {
        match self.session.pending().load() {
            Ok(queue) => self.pending.entries = queue.entries,
            Err(e) => self.status = format!("cannot read pending queue: {e}"),
        }
        self.pending.present = self
            .pending
            .entries
            .iter()
            .map(|e| std::fs::symlink_metadata(&e.item.path).is_ok())
            .collect();
        self.pending.reconcile_filter();
    }

    fn reload_history(&mut self) {
        match self.session.journal().read() {
            Ok(records) => {
                self.history.restored = records
                    .restored()
                    .into_iter()
                    .map(|(op, item)| (op.to_owned(), item.to_owned()))
                    .collect();
                let mut ops = operations(&records.entries);
                ops.reverse();
                self.history.ops = ops;
            }
            Err(e) => self.status = format!("cannot read history: {e}"),
        }
        self.history.reconcile_filter();
    }

    pub fn set_status(&mut self, message: &str) {
        message.clone_into(&mut self.status);
    }

    // ----------------------------------------------------------- input ----

    pub fn on_key(&mut self, key: KeyEvent) -> Effect {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Effect::Quit;
        }
        self.status.clear();
        if let Some(modal) = self.modal.take() {
            return self.on_modal_key(modal, key);
        }
        let Some(key) = self.keymap.translate(key) else {
            return Effect::None;
        };
        match key.code {
            KeyCode::Char('I') if !matches!(self.view, View::Explore | View::Duplicates) => {
                if !self.hidden_details.remove(&self.view) {
                    self.hidden_details.insert(self.view);
                }
                Effect::None
            }
            KeyCode::Char('q') => Effect::Quit,
            KeyCode::Esc
                if self.view == View::Duplicates && self.duplicates.progress().is_some() =>
            {
                self.duplicates.cancel();
                Effect::None
            }
            KeyCode::Esc if self.view == View::Pending && !self.pending.filter.is_empty() => {
                self.on_pending_key(key)
            }
            KeyCode::Esc if self.view == View::History && !self.history.filter.is_empty() => {
                self.on_history_key(key)
            }
            KeyCode::Esc if self.scanning => Effect::CancelScan,
            KeyCode::Esc if self.asking.is_some() => Effect::CancelAi,
            KeyCode::Char('?') => {
                self.modal = Some(Modal::Help);
                Effect::None
            }
            KeyCode::Char(c @ '1'..='5') => self.switch(View::ALL[usize::from(c as u8 - b'1')]),
            KeyCode::Char('0') => {
                let report = ScanReport {
                    items: self.rows.iter().map(|row| row.item.clone()).collect(),
                    ..ScanReport::default()
                };
                match raccoon_core::dashboard::Dashboard::read(
                    &self.session,
                    self.scanned.then_some(&report),
                    self.now,
                ) {
                    Ok(dashboard) => {
                        let volume =
                            dashboard
                                .volume
                                .map_or("Disk space unavailable".to_owned(), |v| {
                                    format!(
                                        "Available {} · used {} of {}",
                                        human_bytes(v.available),
                                        human_bytes(v.used),
                                        human_bytes(v.capacity)
                                    )
                                });
                        self.notice("Your storage", &format!("{volume}\nReady to clean: {}\nNeeds review: {}\nManaged in another app: {}\nKept by policy: {}\nAllocation estimates from discovered items.\nTrash still uses disk space. Shared blocks and snapshots affect savings.\n{}",human_bytes(dashboard.ready.bytes),human_bytes(dashboard.review.bytes),human_bytes(dashboard.managed.bytes),human_bytes(dashboard.kept.bytes),if self.warnings>0 {"Partial scan: some locations were unavailable."} else if !self.scanned {"Scan needed for category totals."} else {"Preview, guided review and archive are available in raccoon web."}));
                    }
                    Err(e) => self.notice("Storage overview unavailable", &e.to_string()),
                }
                Effect::None
            }
            _ => match self.view {
                View::Clean => self.on_clean_key(key),
                View::Explore => self.on_explore_key(key),
                View::Pending => self.on_pending_key(key),
                View::History => self.on_history_key(key),
                View::Duplicates => self.on_duplicate_key(key),
            },
        }
    }

    fn on_duplicate_key(&mut self, key: KeyEvent) -> Effect {
        let state = &mut self.duplicates;
        match key.code {
            KeyCode::Char('r') if key.modifiers == KeyModifiers::NONE => {
                state.start(self.explore.path.clone());
            }
            KeyCode::Up | KeyCode::Char('k') => state.cursor = state.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => {
                if state.paths().nth(state.cursor + 1).is_some() {
                    state.cursor += 1;
                }
            }
            KeyCode::Char('i' | 'y' | 'v') => {
                if let Some((_, path, _)) = state.paths().nth(state.cursor) {
                    match key.code {
                        KeyCode::Char('y') => return Effect::CopyPath(path.clone()),
                        KeyCode::Char('v') => return Effect::RevealPath(path.clone()),
                        _ => {
                            self.modal = Some(Modal::FullPath {
                                path: path.clone(),
                                offset: 0,
                            });
                        }
                    }
                }
            }
            KeyCode::Char(' ') => state.mark_keep(),
            KeyCode::Char('d') => {
                let proof = state.paths().nth(state.cursor).and_then(|(group, _, _)| {
                    let keeper = group.paths.iter().find(|path| state.kept.contains(*path))?;
                    let copy_identity = raccoon_core::scan::Identity::of(keeper).ok()?;
                    group
                        .paths
                        .iter()
                        .filter(|path| *path != keeper)
                        .map(|path| {
                            Some(raccoon_core::workflows::CopyProof {
                                source: path.clone(),
                                source_identity: raccoon_core::scan::Identity::of(path).ok()?,
                                copy: keeper.clone(),
                                copy_identity,
                            })
                        })
                        .collect::<Option<Vec<_>>>()
                });
                if let Some(proofs) = proof {
                    let mut lines=vec![DialogLine::Text("Contents are verified again. Protected and changed files are refused. Trash still uses disk space.".to_owned())];
                    for proof in &proofs {
                        lines.push(DialogLine::Item {
                            bytes: 0,
                            path: proof.source.display().to_string(),
                            note: format!("keeper: {}", proof.copy.display()),
                        });
                    }
                    self.modal = Some(Modal::Confirm(Confirm {
                        title: "Move reviewed duplicates to Trash?".to_owned(),
                        lines,
                        on_yes: OnYes::Run(Op::TrashCopies(proofs)),
                    }));
                } else {
                    self.notice("Choose a keeper","Press Space on the copy to keep in this group, then d to review the other copies.");
                }
            }
            KeyCode::Char('e') => {
                if let Some(text) = state.export() {
                    return Effect::CopyDuplicateExport(text);
                }
                self.set_status("Mark a copy to keep before exporting.");
            }
            _ => {}
        }
        Effect::None
    }

    fn switch(&mut self, view: View) -> Effect {
        if self.view == View::Explore && view != View::Explore {
            self.explore.stop_preload();
        }
        self.view = view;
        match view {
            View::Pending => self.reload_pending(),
            View::History => self.reload_history(),
            View::Explore if !self.explore.initialized() => {
                return self.explore_to(self.explore.path.clone(), None);
            }
            _ => {}
        }
        Effect::None
    }

    fn set_clean_filter(&mut self, text: String) {
        if let Err(error) = crate::explore_view::Filter::parse(text.clone(), self.now) {
            self.notice("Invalid filter", &error);
            return;
        }
        self.filter = text;
        self.cursor = 0;
        self.refresh();
    }

    fn on_modal_key(&mut self, modal: Modal, key: KeyEvent) -> Effect {
        match modal {
            Modal::ExploreFilter {
                text,
                original,
                selected,
                error,
            } => {
                self.edit_explore_filter(key, text, original, selected, error);
            }
            Modal::Location {
                mut text,
                choices,
                mut cursor,
            } => {
                match key.code {
                    KeyCode::Esc => return Effect::None,
                    KeyCode::Enter => {
                        if text.trim().is_empty() {
                            return choices
                                .get(cursor)
                                .map_or(Effect::None, |(_, path)| Effect::JumpPath(path.clone()));
                        }
                        return Effect::JumpPath(PathBuf::from(text.trim()));
                    }
                    KeyCode::Up => cursor = cursor.saturating_sub(1),
                    KeyCode::Down => cursor = (cursor + 1).min(choices.len().saturating_sub(1)),
                    KeyCode::Backspace => {
                        text.pop();
                    }
                    KeyCode::Char(ch) if !ch.is_control() => text.push(ch),
                    _ => {}
                }
                self.modal = Some(Modal::Location {
                    text,
                    choices,
                    cursor,
                });
            }
            Modal::FullPath { path, offset } => {
                return self.on_full_path_key(path, offset, key.code);
            }
            Modal::Help if key.code == KeyCode::Char('/') => {
                self.modal = Some(Modal::HelpSearch(String::new()));
            }
            Modal::HelpSearch(mut query) => {
                match key.code {
                    KeyCode::Esc => {
                        self.modal = Some(Modal::Help);
                        return Effect::None;
                    }
                    KeyCode::Backspace => {
                        query.pop();
                    }
                    KeyCode::Char(ch) if !ch.is_control() => query.push(ch),
                    _ => {}
                }
                self.modal = Some(Modal::HelpSearch(query));
            }
            Modal::Filter(mut text) => match key.code {
                KeyCode::Enter => match self.view {
                    View::Pending => {
                        self.pending.filter = text;
                        self.pending.reconcile_filter();
                    }
                    View::History => {
                        self.history.filter = text;
                        self.history.reconcile_filter();
                    }
                    _ => self.set_clean_filter(text),
                },
                KeyCode::Esc => {}
                KeyCode::Backspace => {
                    text.pop();
                    self.modal = Some(Modal::Filter(text));
                }
                KeyCode::Char(c) => {
                    text.push(c);
                    self.modal = Some(Modal::Filter(text));
                }
                _ => self.modal = Some(Modal::Filter(text)),
            },
            // Only a plain `y` confirms; every other key, including Ctrl-y
            // and Enter, cancels.
            Modal::Confirm(confirm) => {
                if key.code == KeyCode::Char('y') && key.modifiers.is_empty() {
                    return match confirm.on_yes {
                        OnYes::Run(op) => Effect::Run(op),
                        OnYes::AskAi => Effect::AskAi,
                    };
                }
                self.set_status("Cancelled; nothing changed.");
            }
            Modal::Help | Modal::Notice { .. } => {}
        }
        Effect::None
    }

    fn on_full_path_key(&mut self, path: PathBuf, offset: usize, key: KeyCode) -> Effect {
        let last = crate::ui::full_path_rows(&path).len().saturating_sub(1);
        let next = match key {
            KeyCode::Esc => return Effect::None,
            KeyCode::Char('y') => {
                self.modal = Some(Modal::FullPath {
                    path: path.clone(),
                    offset,
                });
                return Effect::CopyPath(path);
            }
            KeyCode::Up => offset.saturating_sub(1),
            KeyCode::Down => offset.saturating_add(1),
            KeyCode::PageUp => offset.saturating_sub(8),
            KeyCode::PageDown => offset.saturating_add(8),
            KeyCode::Home => 0,
            KeyCode::End => last,
            _ => offset,
        };
        self.modal = Some(Modal::FullPath {
            path,
            offset: next.min(last),
        });
        Effect::None
    }

    fn move_cursor(cursor: &mut usize, len: usize, key: KeyCode) -> bool {
        let last = len.saturating_sub(1);
        *cursor = match key {
            KeyCode::Char('j') | KeyCode::Down => (*cursor + 1).min(last),
            KeyCode::Char('k') | KeyCode::Up => cursor.saturating_sub(1),
            KeyCode::Char('g') | KeyCode::Home => 0,
            KeyCode::Char('G') | KeyCode::End => last,
            KeyCode::PageDown => (*cursor + 10).min(last),
            KeyCode::PageUp => cursor.saturating_sub(10),
            _ => return false,
        };
        true
    }

    fn on_clean_key(&mut self, key: KeyEvent) -> Effect {
        if self.pane == Pane::Items && range_key(key) {
            self.extend_clean_selection(key.code);
            return Effect::None;
        }
        match key.code {
            KeyCode::Char('D') => self.show_docker(),
            KeyCode::Char('p') if self.pane == Pane::Items => {
                if let Some(row) = self.current() {
                    return Effect::PreviewPath(row.item.path.clone(), row.item.identity);
                }
            }
            KeyCode::Char('K' | 'z') if self.pane == Pane::Items => {
                if let Some(row) = self.current() {
                    let item = row.item.clone();
                    let saved = (|| {
                        let mut preferences =
                            raccoon_core::insights::Preferences::load(&self.session.env)?;
                        preferences.set(
                            &item,
                            if key.code == KeyCode::Char('K') {
                                raccoon_core::insights::ExclusionKind::Keep
                            } else {
                                raccoon_core::insights::ExclusionKind::Snooze
                            },
                            self.now,
                        );
                        preferences.save(&self.session.env, &Actor::Human)
                    })();
                    match saved {
                        Ok(()) => {
                            self.selected.remove(&item.id);
                            self.set_status(
                                "Preference saved. Manage saved preferences in raccoon web.",
                            );
                            return Effect::Scan;
                        }
                        Err(e) => self.notice("Could not save preference", &e.to_string()),
                    }
                }
            }
            KeyCode::Char('i' | 'y') if self.pane == Pane::Items => {
                if let Some(row) = self.current() {
                    let path = row.item.path.clone();
                    if key.code == KeyCode::Char('y') {
                        return Effect::CopyPath(path);
                    }
                    self.modal = Some(Modal::FullPath { path, offset: 0 });
                }
            }
            KeyCode::Tab => {
                self.pane = match self.pane {
                    Pane::Categories => Pane::Items,
                    Pane::Items => Pane::Categories,
                };
            }
            KeyCode::Char('h') | KeyCode::Left => self.pane = Pane::Categories,
            KeyCode::Char('l') | KeyCode::Right => self.pane = Pane::Items,
            KeyCode::Char('r') if !self.scanning => {
                self.scanning = true;
                return Effect::Scan;
            }
            KeyCode::Char('/') => self.modal = Some(Modal::Filter(self.filter.clone())),
            KeyCode::Esc if !self.filter.is_empty() => {
                self.filter.clear();
                self.refresh();
            }
            KeyCode::Char('o') => {
                self.sort = self.sort.next();
                self.cursor = 0;
                self.refresh();
            }
            KeyCode::Char(' ') => self.toggle_current(),
            KeyCode::Enter if self.pane == Pane::Items => self.toggle_expanded(),
            KeyCode::Char('a') => self.select_auto(),
            KeyCode::Char('A') => self.selected.clear(),
            KeyCode::Char('d') => self.confirm_remove(false),
            KeyCode::Char('S') => self.confirm_remove(true),
            KeyCode::Char('s') => return self.request_suggestions(),
            code if self.pane == Pane::Categories => {
                let mut index = self.category_index();
                if Self::move_cursor(&mut index, self.categories.len(), code) {
                    self.category = self.categories[index].category;
                    self.cursor = 0;
                    self.refresh();
                }
            }
            code => {
                if Self::move_cursor(&mut self.cursor, self.visible.len(), code) {
                    self.refresh_decision();
                }
            }
        }
        Effect::None
    }

    fn extend_clean_selection(&mut self, key: KeyCode) {
        if self.visible.is_empty() {
            return;
        }
        let previous = self.cursor;
        Self::move_cursor(&mut self.cursor, self.visible.len(), key);
        let start = previous.min(self.cursor);
        let end = previous.max(self.cursor);
        for line in &self.visible[start..=end] {
            match *line {
                Line::Item(i) | Line::Member(i, _) if self.rows[i].action != Action::Never => {
                    self.selected.insert(self.rows[i].item.id.clone());
                }
                Line::Group(i) => {
                    let ids = self.selectable(&self.groups[i]);
                    self.selected.extend(ids);
                }
                _ => {}
            }
        }
        self.refresh_decision();
    }

    fn toggle_current(&mut self) {
        if let Some(group) = self.current_group() {
            let ids = self.selectable(group);
            if ids.is_empty() {
                self.set_status("None of these items will be cleaned; Enter lists them.");
            } else if ids.iter().all(|id| self.selected.contains(id)) {
                for id in &ids {
                    self.selected.remove(id);
                }
            } else {
                self.selected.extend(ids);
            }
            return;
        }
        let Some(row) = self.current() else { return };
        if row.action == Action::Never {
            self.status = format!("This item will not be cleaned: {}", row.reason);
            return;
        }
        let id = row.item.id.clone();
        if !self.selected.remove(&id) {
            self.selected.insert(id);
        }
    }

    /// Lists or hides a group's members. On a member line it closes the
    /// member's group and moves to the group's line.
    fn toggle_expanded(&mut self) {
        let Some(&line) = self.visible.get(self.cursor) else {
            return;
        };
        let (g, closing_from_member) = match line {
            Line::Group(g) => (g, false),
            Line::Member(_, g) => (g, true),
            Line::Item(_) => return,
        };
        let id = self.groups[g].id.clone();
        if !self.expanded.remove(&id) {
            self.expanded.insert(id.clone());
        }
        self.refresh();
        if closing_from_member
            && let Some(at) = self
                .visible
                .iter()
                .position(|l| matches!(l, Line::Group(g) if self.groups[*g].id == id))
        {
            self.cursor = at;
            self.refresh_decision();
        }
    }

    /// Selects every visible item the policy allows without asking.
    fn select_auto(&mut self) {
        let auto: Vec<String> = self
            .visible_items()
            .map(|i| &self.rows[i])
            .filter(|r| r.action == Action::Auto)
            .map(|r| r.item.id.clone())
            .collect();
        self.selected.extend(auto);
    }

    /// Opens the confirmation for the selection, or for the highlighted
    /// item when nothing is selected.
    fn confirm_remove(&mut self, review: bool) {
        let ids: Vec<String> = if self.selected.is_empty()
            && let Some(group) = self.current_group()
        {
            let ids = self.selectable(group);
            if ids.is_empty() {
                self.set_status("None of these items will be cleaned.");
                return;
            }
            ids
        } else if self.selected.is_empty() {
            match self.current() {
                Some(row) if row.action != Action::Never => vec![row.item.id.clone()],
                Some(row) => {
                    self.status = format!("This item will not be cleaned: {}", row.reason);
                    return;
                }
                None => {
                    self.set_status("Nothing to remove.");
                    return;
                }
            }
        } else {
            self.selected.iter().cloned().collect()
        };
        let chosen: Vec<&Row> = self
            .rows
            .iter()
            .filter(|r| ids.contains(&r.item.id))
            .collect();
        let visible: HashSet<&String> = self
            .visible_items()
            .map(|i| &self.rows[i].item.id)
            .collect();
        let hidden = chosen
            .iter()
            .filter(|r| !visible.contains(&r.item.id))
            .count();
        let entries: Vec<(&Item, String)> = chosen
            .iter()
            .map(|r| {
                let note = if r.action == Action::Ask {
                    "needs approval"
                } else {
                    ""
                };
                (&r.item, note.to_owned())
            })
            .collect();
        let mut lines = self.removal_lines(&entries);
        let asks = chosen.iter().filter(|r| r.action == Action::Ask).count();
        if asks > 0 && !review {
            lines.push(DialogLine::Text(format!(
                "{} {} your approval; pressing y approves {}.",
                count(asks),
                if asks == 1 { "needs" } else { "need" },
                if asks == 1 { "it" } else { "them" },
            )));
        }
        if hidden > 0 {
            lines.push(DialogLine::Text(format!(
                "{} {} hidden by the current filter or category.",
                count(hidden),
                if hidden == 1 { "is" } else { "are" },
            )));
        }
        if review {
            self.modal = Some(Modal::Notice {
                title: format!("Review {} for removal", count(chosen.len())),
                lines,
            });
            return;
        }
        self.modal = Some(Modal::Confirm(Confirm {
            title: format!("Remove {}?", count(chosen.len())),
            lines,
            on_yes: OnYes::Run(Op::Remove(ids)),
        }));
    }

    /// Groups items by how they will be removed, with counts and totals.
    /// Shared by every dialog that removes something.
    fn removal_lines(&self, items: &[(&Item, String)]) -> Vec<DialogLine> {
        let config = &self.session.config;
        let mut lines = Vec::new();
        for mode in [RemoveMode::Delete, RemoveMode::Trash] {
            let group: Vec<&(&Item, String)> = items
                .iter()
                .filter(|(i, _)| config.remove_mode_for(i) == mode)
                .collect();
            if group.is_empty() {
                continue;
            }
            let bytes: u64 = group.iter().map(|(i, _)| i.bytes).sum();
            lines.push(DialogLine::Heading(format!(
                "{}: {}, {}",
                match mode {
                    RemoveMode::Delete => "Delete permanently (cannot be restored)",
                    RemoveMode::Trash => "Move to Trash (restore with u in History)",
                },
                count(group.len()),
                human_bytes(bytes)
            )));
            lines.extend(
                group
                    .iter()
                    .take(GROUP_ROWS)
                    .map(|(i, note)| DialogLine::Item {
                        bytes: i.bytes,
                        path: self.show(&i.path),
                        note: note.clone(),
                    }),
            );
            if group.len() > GROUP_ROWS {
                lines.push(DialogLine::Text(format!(
                    "  … and {} more",
                    group.len() - GROUP_ROWS
                )));
            }
        }
        let total: u64 = items.iter().map(|(i, _)| i.bytes).sum();
        lines.push(DialogLine::Text(format!(
            "Total: {}, {}",
            count(items.len()),
            human_bytes(total)
        )));
        lines
    }

    fn edit_explore_filter(
        &mut self,
        key: KeyEvent,
        mut text: String,
        original: crate::explore_view::Filter,
        selected: Option<PathBuf>,
        mut error: Option<String>,
    ) {
        match key.code {
            KeyCode::Esc => {
                if !self.explore.files_only {
                    self.explore.set_filter(original, selected);
                }
                return;
            }
            KeyCode::Backspace => {
                text.pop();
            }
            KeyCode::Char(ch) if !ch.is_control() => text.push(ch),
            _ => {}
        }
        if !self.explore.files_only || key.code == KeyCode::Enter {
            match crate::explore_view::Filter::parse(text.clone(), self.now)
                .map(|filter| filter.in_home(&self.session.env.home))
            {
                Ok(filter) => {
                    self.explore.set_filter(filter, selected.clone());
                    if key.code == KeyCode::Enter {
                        return;
                    }
                    error = None;
                }
                Err(reason) => error = Some(reason),
            }
        }
        self.modal = Some(Modal::ExploreFilter {
            text,
            original,
            selected,
            error,
        });
    }

    fn on_explore_key(&mut self, key: KeyEvent) -> Effect {
        match key.code {
            KeyCode::Char('V') => {
                self.set_status("Reading filesystem usage…");
                return Effect::VolumeUsage(self.explore.path.clone());
            }

            KeyCode::Char(':') => {
                self.modal = Some(Modal::Location {
                    text: String::new(),
                    choices: self.explore.locations.choices(),
                    cursor: 0,
                });
            }
            KeyCode::Char('P') => {
                let file = self.session.env.state_dir.join("explore-pins.json");
                self.status = match self.explore.locations.toggle(&self.explore.path, &file) {
                    Ok(true) => "Pinned this folder.".to_owned(),
                    Ok(false) => "Unpinned this folder.".to_owned(),
                    Err(error) => format!("Cannot save pins: {error}"),
                };
            }

            KeyCode::Char('i') => self.explore.inspector.toggle(),
            KeyCode::Char('y' | 'v') => {
                if let Some(entry) = self.explore.entries.get(self.explore.cursor) {
                    return if key.code == KeyCode::Char('y') {
                        Effect::CopyPath(entry.path.clone())
                    } else {
                        Effect::RevealPath(entry.path.clone())
                    };
                }
            }
            KeyCode::Char('p') if self.explore.files_only => {
                if let Some(entry) = self.explore.entries.get(self.explore.cursor)
                    && let Some(parent) = entry.path.parent()
                {
                    return self.explore_to(parent.to_path_buf(), Some(entry.path.clone()));
                }
            }

            KeyCode::Char('/') => {
                let original = self.explore.filter.clone();
                self.modal = Some(Modal::ExploreFilter {
                    text: original.text.clone(),
                    original,
                    selected: self
                        .explore
                        .entries
                        .get(self.explore.cursor)
                        .map(|e| e.path.clone()),
                    error: None,
                });
            }
            KeyCode::Char('o') => self.explore.cycle_order(),
            KeyCode::Char('f') => self.explore.toggle_files(),
            KeyCode::Backspace | KeyCode::Char('h') | KeyCode::Left if self.explore.files_only => {
                self.explore.toggle_files();
            }

            KeyCode::Enter | KeyCode::Char('l') | KeyCode::Right => {
                if let Some(entry) = self.explore.entries.get(self.explore.cursor)
                    && entry.is_dir
                    && !self.explore.blocked
                {
                    let path = entry.path.clone();
                    self.explore.open(path.clone());
                    return Effect::Explore(path);
                }
            }
            KeyCode::Backspace | KeyCode::Char('h') | KeyCode::Left => {
                if let Some(parent) = self.explore.path.parent() {
                    let child = self.explore.path.clone();
                    return self.explore_to(parent.to_path_buf(), Some(child));
                }
            }
            KeyCode::Char('r') => self.explore.refresh(),
            code => {
                Self::move_cursor(&mut self.explore.cursor, self.explore.entries.len(), code);
            }
        }
        Effect::None
    }

    pub fn show_volume(&mut self, usage: raccoon_core::explore::VolumeUsage) {
        let folder = self.show(&self.explore.path);
        let mut lines = vec![
            DialogLine::Text(folder),
            DialogLine::Text(format!(
                "Capacity: {}   Used: {}   Available: {}",
                human_bytes(usage.capacity),
                human_bytes(usage.used),
                human_bytes(usage.available)
            )),
        ];
        let allocation = if self.explore.loading()
            || self.explore.error.is_some() && self.explore.entries.is_empty()
        {
            "Explore listing: unavailable".to_owned()
        } else {
            let bytes = self
                .explore
                .entries
                .iter()
                .fold(0u64, |total, entry| total.saturating_add(entry.bytes));
            let qualifier = if self.explore.stale {
                " (stale)"
            } else if self.explore.files_only || !self.explore.filter.text.trim().is_empty() {
                " (subset)"
            } else {
                ""
            };
            format!("Displayed Explore rows: {}{qualifier}", human_bytes(bytes))
        };
        lines.push(DialogLine::Text(allocation));
        lines.extend([
            DialogLine::Text("Volume totals include data outside this folder.".to_owned()),
            DialogLine::Text(
                "Permissions, snapshots, and shared blocks can affect the totals.".to_owned(),
            ),
            DialogLine::Text("Displayed bytes are an estimate of allocation.".to_owned()),
        ]);
        self.status.clear();
        self.modal = Some(Modal::Notice {
            title: "Volume usage".to_owned(),
            lines,
        });
    }

    fn explore_to(&mut self, path: PathBuf, reselect: Option<PathBuf>) -> Effect {
        self.explore.navigate(path.clone(), reselect);
        self.explore
            .request
            .as_ref()
            .map_or(Effect::None, |_| Effect::Explore(path))
    }

    fn move_filtered(cursor: &mut usize, visible: &[usize], key: KeyCode) {
        let Some(mut position) = visible.iter().position(|index| index == cursor) else {
            return;
        };
        if Self::move_cursor(&mut position, visible.len(), key) {
            *cursor = visible[position];
        }
    }

    fn on_pending_key(&mut self, key: KeyEvent) -> Effect {
        if range_key(key) {
            let visible = self.pending.visible();
            if let Some(previous) = visible.iter().position(|&i| i == self.pending.cursor) {
                let mut position = previous;
                Self::move_cursor(&mut position, visible.len(), key.code);
                self.pending.cursor = visible[position];
                for &index in &visible[previous.min(position)..=previous.max(position)] {
                    if self.pending.present.get(index) == Some(&true) {
                        self.pending
                            .selected
                            .insert(self.pending.entries[index].item.id.clone());
                    }
                }
            }
            return Effect::None;
        }
        match key.code {
            KeyCode::Char('/') => self.modal = Some(Modal::Filter(self.pending.filter.clone())),
            KeyCode::Esc => {
                self.pending.filter.clear();
                self.pending.reconcile_filter();
            }

            KeyCode::Char(' ') => {
                if let Some(e) = self.pending.entries.get(self.pending.cursor) {
                    let id = e.item.id.clone();
                    if !self.pending.selected.remove(&id) {
                        self.pending.selected.insert(id);
                    }
                }
            }
            KeyCode::Char('d') => self.confirm_pending(true, false),
            KeyCode::Char('S') => self.confirm_pending(true, true),
            KeyCode::Char('x') => self.confirm_pending(false, false),
            code => {
                let visible = self.pending.visible();
                Self::move_filtered(&mut self.pending.cursor, &visible, code);
            }
        }
        Effect::None
    }

    /// Approve or reject the selected entries, or the highlighted one.
    fn confirm_pending(&mut self, approve: bool, review: bool) {
        let ids: Vec<String> = if self.pending.selected.is_empty() {
            self.pending
                .entries
                .get(self.pending.cursor)
                .map(|e| vec![e.item.id.clone()])
                .unwrap_or_default()
        } else {
            self.pending.selected.iter().cloned().collect()
        };
        if ids.is_empty() {
            self.set_status("No items are waiting for approval.");
            return;
        }
        let entries: Vec<(&Item, String)> = self
            .pending
            .entries
            .iter()
            .filter(|e| ids.contains(&e.item.id))
            .map(|e| (&e.item, e.reason.clone()))
            .collect();
        if review {
            self.modal = Some(Modal::Notice {
                title: format!("Review {} awaiting approval", count(ids.len())),
                lines: self.removal_lines(&entries),
            });
            return;
        }
        let (title, lines, op) = if approve {
            (
                format!("Approve and remove {}?", count(ids.len())),
                self.removal_lines(&entries),
                Op::Approve(ids),
            )
        } else {
            let lines = entries
                .iter()
                .map(|(i, reason)| DialogLine::Item {
                    bytes: i.bytes,
                    path: self.show(&i.path),
                    note: reason.clone(),
                })
                .collect();
            (
                format!("Reject {}? Nothing is removed.", count(ids.len())),
                lines,
                Op::Reject(ids),
            )
        };
        self.modal = Some(Modal::Confirm(Confirm {
            title,
            lines,
            on_yes: OnYes::Run(op),
        }));
    }

    fn on_history_key(&mut self, key: KeyEvent) -> Effect {
        match key.code {
            KeyCode::Char('/') => self.modal = Some(Modal::Filter(self.history.filter.clone())),
            KeyCode::Esc => {
                self.history.filter.clear();
                self.history.reconcile_filter();
            }

            KeyCode::Char('d') if key.modifiers.is_empty() => self.confirm_forget_history(false),
            KeyCode::Char('D')
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.confirm_forget_history(true);
            }
            KeyCode::Char('u') => {
                let Some(op) = self.history.ops.get(self.history.cursor) else {
                    return Effect::None;
                };
                let restorable = self.history.restorable(op);
                if restorable.is_empty() {
                    self.set_status("Nothing in this operation can be restored.");
                    return Effect::None;
                }
                let lines = restorable
                    .iter()
                    .map(|e| DialogLine::Item {
                        bytes: e.bytes,
                        path: self.show(&e.path),
                        note: String::new(),
                    })
                    .collect();
                self.modal = Some(Modal::Confirm(Confirm {
                    title: format!("Put back {} from the Trash?", count(restorable.len())),
                    lines,
                    on_yes: OnYes::Run(Op::Restore(op.op_id.clone())),
                }));
            }
            code => {
                let visible = self.history.visible();
                Self::move_filtered(&mut self.history.cursor, &visible, code);
            }
        }
        Effect::None
    }

    fn confirm_forget_history(&mut self, all: bool) {
        let (title, id) = if all && !self.history.ops.is_empty() {
            (
                "Clear all history, including filtered-out operations?".to_owned(),
                None,
            )
        } else if !all {
            let Some(op) = self.history.ops.get(self.history.cursor) else {
                return;
            };
            (
                "Remove the selected operation from history?".to_owned(),
                Some(op.op_id.clone()),
            )
        } else {
            return;
        };
        self.modal = Some(Modal::Confirm(Confirm {
            title,
            lines: vec![
                DialogLine::Text("Files in Trash stay there.".to_owned()),
                DialogLine::Text(
                    "Raccoon loses the ability to restore forgotten removals.".to_owned(),
                ),
            ],
            on_yes: OnYes::Run(Op::ForgetHistory(id)),
        }));
    }

    /// Items worth asking about: visible and not refused by the policy.
    fn suggestion_candidates(&self) -> Vec<&Item> {
        self.visible_items()
            .map(|i| &self.rows[i])
            .filter(|r| r.action != Action::Never)
            .map(|r| &r.item)
            .collect()
    }

    /// On-device models run straight away; remote ones ask first because
    /// item metadata leaves the machine.
    fn request_suggestions(&mut self) -> Effect {
        if self.scanning {
            self.set_status("Wait for the scan to finish before asking AI.");
            return Effect::None;
        }
        if self.asking.is_some() {
            self.set_status("Already asking; Esc cancels.");
            return Effect::None;
        }
        let advisor = match (self.advisor_factory)(&self.session.config.ai) {
            Ok(advisor) => advisor,
            Err(e) => {
                self.notice("AI suggestions are off", &e.to_string());
                return Effect::None;
            }
        };
        if let raccoon_ai::Availability::Unavailable(reason) = advisor.quick_availability() {
            self.notice(&format!("{} is not available", advisor.name()), &reason);
            return Effect::None;
        }
        let count_items = self.suggestion_candidates().len().min(advisor.max_items());
        if count_items == 0 {
            self.set_status("Nothing to ask about.");
            return Effect::None;
        }
        if !advisor.remote() {
            return Effect::AskAi;
        }
        let paths = raccoon_ai::payload(self.session.config.ai.send_paths);
        self.modal = Some(Modal::Confirm(Confirm {
            title: format!("Ask {} about {}?", advisor.name(), count(count_items)),
            lines: vec![
                DialogLine::Text(format!(
                    "Sends to: {} ({})",
                    advisor.provider(),
                    advisor.name()
                )),
                DialogLine::Text(format!("What: {paths}, sizes, ages, rule names.")),
                DialogLine::Text("Not sent: file contents.".to_owned()),
                DialogLine::Text("Uses your own login; it may count against your plan.".to_owned()),
                DialogLine::Text("Suggestions are advice; nothing is removed.".to_owned()),
            ],
            on_yes: OnYes::AskAi,
        }));
        Effect::None
    }

    /// Shows `text` in a notice, wrapped at word boundaries so long
    /// errors and their hints stay readable.
    fn show_docker(&mut self) {
        use raccoon_core::docker::DockerUsage;
        let lines = match &self.docker {
            Some(DockerUsage::Ok {
                reclaimable_bytes,
                by_type,
                ..
            }) => {
                let mut lines = vec![DialogLine::Text(format!(
                    "Estimated reclaimable without volumes: {}",
                    human_bytes(*reclaimable_bytes)
                ))];
                lines.extend(by_type.iter().map(|kind| {
                    DialogLine::Text(format!(
                        "{} · {} used · {} reclaimable",
                        raccoon_core::util::sanitize_display(&kind.kind),
                        human_bytes(kind.size_bytes),
                        human_bytes(kind.reclaimable_bytes)
                    ))
                }));
                lines.push(DialogLine::Text(
                    "Read-only Docker report. File cleanup totals exclude Docker.".to_owned(),
                ));
                lines
            }
            Some(DockerUsage::Unavailable { reason }) => {
                vec![DialogLine::Text(raccoon_core::util::sanitize_display(
                    reason,
                ))]
            }
            None => vec![DialogLine::Text(
                "Docker usage is available after a full scan.".to_owned(),
            )],
        };
        self.modal = Some(Modal::Notice {
            title: "Docker usage".to_owned(),
            lines,
        });
    }

    pub(crate) fn notice(&mut self, title: &str, text: &str) {
        const WIDTH: usize = 70;
        let mut lines = Vec::new();
        let mut line = String::new();
        for word in text.split_whitespace() {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > WIDTH {
                lines.push(DialogLine::Text(std::mem::take(&mut line)));
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            lines.push(DialogLine::Text(line));
        }
        self.modal = Some(Modal::Notice {
            title: title.to_owned(),
            lines,
        });
    }

    /// Prepares an AI request for the worker thread, or explains why not.
    pub fn start_ai(&mut self) -> Option<AiJob> {
        let advisor = match (self.advisor_factory)(&self.session.config.ai) {
            Ok(advisor) => advisor,
            Err(e) => {
                self.notice("AI suggestions are off", &e.to_string());
                return None;
            }
        };
        let items: Vec<Item> = self.suggestion_candidates().into_iter().cloned().collect();
        self.asking = Some(Asking {
            backend: advisor.name(),
            items: items.len().min(advisor.max_items()),
            started: Instant::now(),
        });
        Some(AiJob {
            advisor,
            env: self.session.env.clone(),
            items,
            send_paths: self.session.config.ai.send_paths,
            now: self.now,
        })
    }

    pub fn on_ai_done(&mut self, result: Result<SuggestReport, AiError>) {
        let backend = self.asking.take().map_or("the model", |a| a.backend);
        match result {
            Ok(report) => {
                self.status = format!(
                    "{} answered for {} of {}{}. {ADVICE_STATUS_SUFFIX}",
                    report.backend,
                    report.suggestions.len(),
                    count(report.sent_items),
                    if report.experimental {
                        " (experimental)"
                    } else {
                        ""
                    }
                );
                self.advised_by = Some(report.backend);
                self.ai_experimental = report.experimental;
                self.unanswered = report.unanswered.into_iter().collect();
                self.suggestions = report
                    .suggestions
                    .into_iter()
                    .map(|s| (s.item_id.clone(), s))
                    .collect();
            }
            Err(AiError::Cancelled { .. }) => self.set_status("Cancelled; nothing was asked."),
            Err(e) => self.notice(&format!("Asking {backend} failed"), &e.to_string()),
        }
    }

    pub fn on_ai_cancelled(&mut self) {
        self.asking = None;
        self.set_status("AI request cancelled.");
    }

    // ------------------------------------------------------ operations ----

    pub(crate) fn preview(&mut self, path: &Path, identity: &raccoon_core::scan::Identity) {
        if let Err(e) = raccoon_core::desktop::preview(path, identity) {
            self.notice("Preview unavailable", &e.to_string());
        }
    }

    fn trash_copies(
        &mut self,
        proofs: &[raccoon_core::workflows::CopyProof],
    ) -> Result<(bool, Vec<DialogLine>), String> {
        let report = self
            .session
            .trash_verified(proofs, &Actor::Human, self.now)
            .map_err(|e| e.to_string())?;
        self.duplicates.report = None;
        Ok(self.outcome_lines(&report.results, report.freed_bytes))
    }

    /// Runs a confirmed operation with human authority (the TUI only runs on
    /// an interactive terminal) and reports the result in a notice. Returns
    /// a rescan when the operation changed what is on disk elsewhere.
    pub fn run(&mut self, op: Op) -> Effect {
        let (rescan, result) = match op {
            Op::TrashCopies(proofs) => (true,self.trash_copies(&proofs)),
            Op::Remove(ids) => (false, self.remove(&ids)),
            Op::ForgetHistory(id) => (
                false,
                self.session.journal().forget(id.as_deref()).map(|removed| {
                    (true, vec![DialogLine::Text(format!("Removed {removed} journal records."))])
                }).map_err(|error| error.to_string()),
            ),
            Op::Approve(ids) => (
                true,
                self.session
                    .approve_pending(&ids, false, &Actor::Human, self.now)
                    .map(|r| {
                        for result in &r.apply.results {
                            if result.outcome.removed() {
                                self.explore.invalidate(&result.path);
                            }
                        }
                        self.outcome_lines(&r.apply.results, r.apply.freed_bytes)
                    })
                    .map_err(|e| e.to_string()),
            ),
            Op::Reject(ids) => (
                false,
                self.session
                    .reject_pending(&ids, false, &Actor::Human)
                    .map(|taken| {
                        (
                            true,
                            vec![DialogLine::Text(format!(
                                "Rejected {}; nothing was removed.",
                                count(taken.len())
                            ))],
                        )
                    })
                    .map_err(|e| e.to_string()),
            ),
            Op::Restore(op_id) => (
                true,
                self.session
                    .restore(Some(&op_id), &Actor::Human, self.now)
                    .map(|r| {
                        for result in &r.results {
                            if result.outcome == RestoreOutcome::Restored {
                                self.explore.invalidate(&result.path);
                            }
                        }
                        let restored = r
                            .results
                            .iter()
                            .filter(|x| x.outcome == RestoreOutcome::Restored)
                            .count();
                        let failed = r
                            .results
                            .iter()
                            .filter(|x| matches!(x.outcome, RestoreOutcome::Failed { .. }))
                            .count();
                        let skipped = r.results.len() - restored - failed;
                        let mut lines = vec![DialogLine::Text(format!(
                            "Put back {restored} of {}.",
                            count(r.results.len())
                        ))];
                        if skipped > 0 {
                            lines.push(DialogLine::Text(format!(
                                "{} cannot come back (deleted permanently or not a cleanup location).",
                                count(skipped)
                            )));
                        }
                        // Problems first: they are what the user must act on.
                        let mut rows: Vec<_> = r.results.iter().collect();
                        rows.sort_by_key(|x| x.outcome == RestoreOutcome::Restored);
                        lines.extend(rows.iter().map(|x| DialogLine::Item {
                            bytes: 0,
                            path: self.show(&x.path),
                            note: match &x.outcome {
                                RestoreOutcome::Restored => "put back".to_owned(),
                                RestoreOutcome::NotRestorable { reason } => reason.clone(),
                                RestoreOutcome::Failed { error } => error.clone(),
                            },
                        }));
                        (failed == 0, lines)
                    })
                    .map_err(|e| e.to_string()),
            ),
        };
        let (title, lines) = match result {
            Ok((true, lines)) => ("Done".to_owned(), lines),
            Ok((false, lines)) => ("Finished with problems".to_owned(), lines),
            Err(e) => ("Failed".to_owned(), vec![DialogLine::Text(e)]),
        };
        self.modal = Some(Modal::Notice { title, lines });
        self.reload_pending();
        self.reload_history();
        if rescan && !self.scanning {
            self.scanning = true;
            Effect::Scan
        } else {
            Effect::None
        }
    }

    fn remove(&mut self, ids: &[String]) -> Result<(bool, Vec<DialogLine>), String> {
        let items: Vec<Item> = self.rows.iter().map(|r| r.item.clone()).collect();
        let policy = self.session.policy().map_err(|e| e.to_string())?;
        let plan = Plan::build(
            &self.session.env,
            &self.session.config,
            &policy,
            &items,
            &Selection::Ids(ids.to_vec()),
            self.now,
        )
        .map_err(|e| e.to_string())?;
        let report = self
            .session
            .apply(&plan, &Actor::Human, false, self.now)
            .map_err(|e| e.to_string())?;
        for result in &report.results {
            if result.outcome.removed() {
                self.explore.invalidate(&result.path);
            }
        }
        let removed: HashSet<&String> = report
            .results
            .iter()
            .filter(|r| r.outcome.removed())
            .map(|r| &r.item_id)
            .collect();
        self.rows.retain(|r| !removed.contains(&r.item.id));
        self.selected.retain(|id| !removed.contains(id));
        self.refresh();
        Ok(self.outcome_lines(&report.results, report.freed_bytes))
    }

    /// A summary line plus one line per item that was not removed.
    fn outcome_lines(
        &self,
        results: &[raccoon_core::exec::ItemResult],
        freed: u64,
    ) -> (bool, Vec<DialogLine>) {
        let mut lines = vec![DialogLine::Text(format!(
            "Processed {}. Trash still uses disk space.",
            human_bytes(freed)
        ))];
        let mut ok = true;
        for r in results {
            let note = match &r.outcome {
                Outcome::Deleted | Outcome::Trashed { .. } => continue,
                Outcome::Refused { reason }
                | Outcome::ChangedSincePlan { detail: reason }
                | Outcome::Failed { error: reason }
                | Outcome::NeedsApproval { reason } => reason.clone(),
                other => other.kind().as_str().replace('_', " "),
            };
            ok = false;
            lines.push(DialogLine::Item {
                bytes: r.bytes,
                path: self.show(&r.path),
                note,
            });
        }
        let deleted = results
            .iter()
            .filter(|r| r.outcome == Outcome::Deleted)
            .count();
        let trashed = results
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::Trashed { .. }))
            .count();
        lines.insert(
            1,
            DialogLine::Text(format!(
                "Removed {} of {}: {deleted} deleted, {trashed} moved to Trash.",
                deleted + trashed,
                count(results.len())
            )),
        );
        (ok, lines)
    }

    pub fn show(&self, path: &Path) -> String {
        raccoon_core::util::sanitize_display(&self.session.env.display(path))
    }
}

/// Item rows listed per group in a dialog; headings, totals and notes are
/// always shown so the decision never depends on scrolling.
const GROUP_ROWS: usize = 5;

fn count(n: usize) -> String {
    if n == 1 {
        "1 item".to_owned()
    } else {
        format!("{n} items")
    }
}

/// Outcome counts as words, e.g. "deleted 2, needs approval 1".
pub fn outcome_summary(counts: &std::collections::BTreeMap<OutcomeKind, usize>) -> String {
    counts
        .iter()
        .map(|(k, v)| format!("{} {v}", k.as_str().replace('_', " ")))
        .collect::<Vec<_>>()
        .join(", ")
}
