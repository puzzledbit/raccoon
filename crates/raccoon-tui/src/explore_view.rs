use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use raccoon_core::explore::{DirectoryId, Entry, EntryOrder, Listing};

const MAX_LISTINGS: usize = 24;
pub const MAX_ROWS: usize = 20_000;
const PRELOAD_COUNT: usize = 8;
const PRELOAD_TIME: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub text: String,
    terms: Vec<String>,
    minimum: u64,
    older_than: Option<i64>,
    extension: Option<String>,
}

impl Filter {
    pub fn parse(text: String, now: i64) -> Result<Self, String> {
        let mut filter = Self::default();
        for term in text.split_whitespace() {
            if let Some(size) = term.strip_prefix("min:") {
                filter.minimum = size
                    .parse::<u64>()
                    .ok()
                    .and_then(|n| n.checked_mul(1024 * 1024))
                    .ok_or_else(|| "Use min:100 for a minimum of 100 MiB.".to_owned())?;
            } else if let Some(age) = term.strip_prefix("older:") {
                let age = raccoon_core::time::parse_duration(age).map_err(|_| {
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
            } else {
                filter.terms.push(term.to_lowercase());
            }
        }
        filter.text = text;
        Ok(filter)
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
            && (self.terms.is_empty() || {
                let path = path.to_string_lossy().to_lowercase();
                self.terms.iter().all(|term| path.contains(term))
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub path: PathBuf,
    pub expected: Option<DirectoryId>,
    pub mode: Mode,
    pub filter: Filter,
    pub order: EntryOrder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Measure,
    Check,
    Refresh,
    Files,
    Preload(u8),
}

#[derive(Debug)]
struct Cached {
    listing: Arc<Listing>,
    used: u64,
    stale: bool,
}

#[derive(Debug)]
struct Batch {
    candidates: VecDeque<(PathBuf, DirectoryId, u8)>,
    deadline: Instant,
    remaining: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inspector {
    Hidden,
    Visible,
}

impl Inspector {
    pub fn visible(self) -> bool {
        self == Self::Visible
    }

    pub fn toggle(&mut self) {
        *self = match self {
            Self::Hidden => Self::Visible,
            Self::Visible => Self::Hidden,
        };
    }
}

#[derive(Debug, Default)]
pub struct Locations {
    pub pins: Vec<PathBuf>,
    recent: VecDeque<PathBuf>,
    positions: VecDeque<(PathBuf, Option<PathBuf>, usize)>,
}

impl Locations {
    pub fn load(path: &Path) -> Self {
        let pins: Vec<PathBuf> = std::fs::read(path)
            .ok()
            .and_then(|data| serde_json::from_slice(&data).ok())
            .unwrap_or_default();
        Self {
            pins: pins
                .into_iter()
                .filter(|p| p.is_absolute())
                .take(12)
                .collect(),
            ..Self::default()
        }
    }

    pub fn toggle(&mut self, path: &Path, state_file: &Path) -> io::Result<bool> {
        let mut pins = self.pins.clone();
        let pinned = if let Some(index) = pins.iter().position(|pin| pin == path) {
            pins.remove(index);
            false
        } else {
            if pins.len() == 12 {
                return Err(io::Error::other("unpin a folder first (12 pin limit)"));
            }
            pins.push(path.to_path_buf());
            true
        };
        raccoon_core::util::write_private_atomic(state_file, &serde_json::to_vec(&pins)?)?;
        self.pins = pins;
        Ok(pinned)
    }

    pub fn choices(&self) -> Vec<(bool, PathBuf)> {
        self.pins
            .iter()
            .map(|path| (true, path.clone()))
            .chain(
                self.recent
                    .iter()
                    .filter(|path| !self.pins.contains(path))
                    .map(|path| (false, path.clone())),
            )
            .collect()
    }

    fn remember(&mut self, path: &Path, selected: Option<PathBuf>, offset: usize) {
        self.positions.retain(|(folder, _, _)| folder != path);
        self.positions
            .push_front((path.to_path_buf(), selected, offset));
        self.positions.truncate(24);
    }

    fn visit(&mut self, path: &Path) {
        self.recent.retain(|entry| entry != path);
        self.recent.push_front(path.to_path_buf());
        self.recent.truncate(12);
    }
}

#[derive(Debug)]
pub struct ExploreState {
    pub path: PathBuf,
    pub entries: Arc<[Entry]>,
    pub cursor: usize,
    pub viewport: Cell<usize>,
    pub locations: Locations,
    pub stale: bool,
    pub blocked: bool,
    pub files_only: bool,
    pub inspector: Inspector,
    pub logical_size: Option<(PathBuf, Option<u64>)>,

    pub filter: Filter,
    pub order: EntryOrder,
    browse_selection: Option<PathBuf>,
    pub error: Option<String>,
    root: PathBuf,
    current: Option<Arc<Listing>>,
    cache: HashMap<PathBuf, Cached>,
    reselect: Option<PathBuf>,
    pub request: Option<Request>,
    sequence: u64,
    clock: u64,
    batch: Option<Batch>,
}

impl ExploreState {
    pub fn new(root: PathBuf) -> Self {
        Self {
            path: root.clone(),
            entries: Arc::default(),
            cursor: 0,
            viewport: Cell::new(0),
            locations: Locations::default(),
            stale: false,
            blocked: false,
            files_only: false,
            inspector: Inspector::Hidden,
            logical_size: None,
            filter: Filter::default(),
            order: EntryOrder::default(),
            browse_selection: None,
            error: None,
            root,
            current: None,
            cache: HashMap::new(),
            reselect: None,
            request: None,
            sequence: 0,
            clock: 0,
            batch: None,
        }
    }

    pub fn set_filter(&mut self, filter: Filter, selected: Option<PathBuf>) {
        self.filter = filter;
        self.update_ordered_view(selected);
    }

    pub fn cycle_order(&mut self) {
        self.order = match self.order {
            EntryOrder::Size => EntryOrder::Modified,
            EntryOrder::Modified => EntryOrder::Name,
            EntryOrder::Name => EntryOrder::Size,
        };
        self.update_ordered_view(None);
    }

    fn update_ordered_view(&mut self, selected: Option<PathBuf>) {
        if self.files_only {
            self.request = Some(self.make_request(self.path.clone(), None, Mode::Files));
        } else {
            self.apply_view(selected);
        }
    }

    fn apply_view(&mut self, selected: Option<PathBuf>) {
        let Some(listing) = &self.current else { return };
        let selected = selected.or_else(|| self.entries.get(self.cursor).map(|e| e.path.clone()));
        if self.filter.text.trim().is_empty() && self.order == EntryOrder::Size {
            self.entries = Arc::clone(&listing.entries);
        } else {
            let mut entries: Vec<_> = listing
                .entries
                .iter()
                .filter(|e| {
                    self.filter
                        .matches(&e.path, e.is_dir, e.bytes, e.newest_mtime)
                })
                .cloned()
                .collect();
            entries.sort_by(|a, b| {
                self.order
                    .rank(a.bytes, a.newest_mtime)
                    .cmp(&self.order.rank(b.bytes, b.newest_mtime))
                    .then_with(|| a.path.cmp(&b.path))
            });
            self.entries = entries.into();
        }
        self.cursor = selected
            .and_then(|path| self.entries.iter().position(|e| e.path == path))
            .unwrap_or_else(|| self.cursor.min(self.entries.len().saturating_sub(1)));
    }

    pub fn loading(&self) -> bool {
        self.current.is_none() && self.request.is_some()
    }

    pub fn toggle_files(&mut self) {
        let path = self.path.clone();
        if self.files_only {
            let reselect = self.browse_selection.take();
            self.navigate(path, reselect);
        } else {
            self.browse_selection = self
                .entries
                .get(self.cursor)
                .map(|entry| entry.path.clone());
            self.locations
                .remember(&path, self.browse_selection.clone(), self.viewport.get());
            self.stop_preload();
            self.reset(path.clone(), None);
            self.files_only = true;
            self.request = Some(self.make_request(path, None, Mode::Files));
        }
    }

    pub fn refreshing(&self) -> bool {
        self.request.as_ref().is_some_and(|request| {
            request.mode == Mode::Refresh || request.mode == Mode::Files && self.current.is_some()
        })
    }

    pub fn initialized(&self) -> bool {
        self.current.is_some() || self.request.is_some() || self.error.is_some()
    }

    pub fn open(&mut self, path: PathBuf) {
        let expected = self
            .current
            .as_ref()
            .and_then(|listing| listing.directories.get(&path))
            .copied();
        let cached = self
            .cache
            .get(&path)
            .and_then(|entry| entry.listing.identity);
        let mode = if cached.is_some() && cached == expected {
            Mode::Check
        } else {
            if self.cache.contains_key(&path) {
                self.invalidate(&path);
            }
            self.reset(path.clone(), None);
            Mode::Measure
        };
        self.request = Some(self.make_request(path, expected, mode));
    }

    pub fn navigate(&mut self, path: PathBuf, reselect: Option<PathBuf>) {
        self.batch = None;
        self.request = None;
        self.reset(path.clone(), reselect);
        self.files_only = false;
        if !self.show_cached(&path) {
            self.request = Some(self.make_request(path, None, Mode::Measure));
        }
        self.trim();
    }

    pub fn refresh(&mut self) {
        if self.refreshing()
            || self
                .request
                .as_ref()
                .is_some_and(|request| request.mode == Mode::Files)
        {
            return;
        }
        self.batch = None;
        self.logical_size = None;
        self.error = None;
        self.request = Some(
            self.make_request(
                self.path.clone(),
                self.current
                    .as_ref()
                    .and_then(|listing| listing.identity)
                    .filter(|_| !self.blocked),
                if self.files_only {
                    Mode::Files
                } else {
                    Mode::Refresh
                },
            ),
        );
    }

    fn reset(&mut self, path: PathBuf, reselect: Option<PathBuf>) {
        if !self.files_only && self.path != path && self.current.is_some() {
            self.locations.remember(
                &self.path,
                self.entries.get(self.cursor).map(|e| e.path.clone()),
                self.viewport.get(),
            );
        }
        let position = self
            .locations
            .positions
            .iter()
            .find(|(folder, _, _)| *folder == path);
        self.viewport
            .set(position.map_or(0, |(_, _, offset)| *offset));
        self.reselect = reselect.or_else(|| position.and_then(|(_, selected, _)| selected.clone()));
        self.path = path;
        self.current = None;
        self.entries = Arc::default();
        self.cursor = 0;
        self.stale = false;
        self.blocked = false;
        self.error = None;
    }

    fn make_request(
        &mut self,
        path: PathBuf,
        expected: Option<DirectoryId>,
        mode: Mode,
    ) -> Request {
        self.sequence += 1;
        Request {
            id: self.sequence,
            path,
            expected,
            mode,
            filter: if mode == Mode::Files {
                self.filter.clone()
            } else {
                Filter::default()
            },
            order: if mode == Mode::Files {
                self.order
            } else {
                EntryOrder::Size
            },
        }
    }

    fn store(&mut self, path: PathBuf, listing: Listing) {
        self.clock += 1;
        self.cache.insert(
            path,
            Cached {
                listing: Arc::new(listing),
                used: self.clock,
                stale: false,
            },
        );
    }

    fn show_cached(&mut self, path: &Path) -> bool {
        let Some(cached) = self.cache.get_mut(path) else {
            return false;
        };
        self.clock += 1;
        cached.used = self.clock;
        self.current = Some(Arc::clone(&cached.listing));
        self.stale = cached.stale;
        self.locations.visit(path);
        let reselect = self.reselect.take();
        self.apply_view(reselect);
        true
    }

    fn trim(&mut self) {
        let mut evictable: Vec<_> = self
            .cache
            .iter()
            .filter(|(path, _)| **path != self.root && !self.path.starts_with(path))
            .map(|(path, cached)| (cached.used, path.clone(), cached.listing.entries.len()))
            .collect();
        evictable.sort_unstable_by_key(|entry| entry.0);
        let mut rows: usize = evictable.iter().map(|entry| entry.2).sum();
        let mut count = evictable.len();
        for (_, path, size) in evictable {
            if count <= MAX_LISTINGS && rows <= MAX_ROWS {
                break;
            }
            self.cache.remove(&path);
            rows -= size;
            count -= 1;
        }
    }

    pub fn invalidate(&mut self, changed: &Path) {
        self.batch = None;
        if self.request.as_ref().is_some_and(|request| {
            request.path.starts_with(changed) || changed.starts_with(&request.path)
        }) {
            self.request = None;
            self.error = Some("Directory changed. Press r to refresh.".to_owned());
        }
        self.cache.retain(|path, cached| {
            cached.stale |= changed.starts_with(path);
            !path.starts_with(changed)
        });
        self.stale |= changed.starts_with(&self.path) || self.path.starts_with(changed);
        self.blocked |= self.path.starts_with(changed);
    }

    pub fn stop_preload(&mut self) {
        self.batch = None;
    }

    pub fn preload_deadline(&self) -> Option<Instant> {
        self.batch.as_ref().map(|batch| batch.deadline)
    }

    pub fn next_preload(&mut self, now: Instant) -> Option<Request> {
        let batch = self.batch.as_mut()?;
        if batch.deadline <= now || batch.remaining == 0 {
            self.batch = None;
            return None;
        }
        while let Some((path, identity, depth)) = batch.candidates.pop_front() {
            if !self.cache.contains_key(&path) {
                batch.remaining -= 1;
                return Some(self.make_request(path, Some(identity), Mode::Preload(depth)));
            }
        }
        self.batch = None;
        None
    }

    pub fn complete_preload(&mut self, request: &Request, listing: Listing) {
        if let Mode::Preload(1) = request.mode
            && let Some(batch) = &mut self.batch
        {
            let slots = batch.remaining.saturating_sub(batch.candidates.len());
            batch.candidates.extend(
                candidates(&listing, None, 2)
                    .filter(|(path, _, _)| !self.cache.contains_key(path))
                    .take(slots),
            );
        }
        self.store(request.path.clone(), listing);
        self.trim();
    }

    pub fn complete(&mut self, request: &Request, result: io::Result<Listing>, now: Instant) {
        if self.request.as_ref() != Some(request) {
            return;
        }
        self.request = None;
        if request.mode == Mode::Files {
            match result {
                Ok(listing) => {
                    let previous = self.entries.get(self.cursor).map(|entry| &entry.path);
                    self.cursor = previous
                        .and_then(|path| {
                            listing.entries.iter().position(|entry| &entry.path == path)
                        })
                        .unwrap_or_else(|| {
                            self.cursor.min(listing.entries.len().saturating_sub(1))
                        });
                    self.entries = Arc::clone(&listing.entries);
                    self.error = listing
                        .incomplete
                        .then(|| "Some files could not be measured.".to_owned());
                    self.current = Some(Arc::new(listing));
                    self.stale = false;
                }
                Err(error) => {
                    self.stale = self.current.is_some();
                    self.error = Some(error.to_string());
                }
            }
            return;
        }
        match result {
            Ok(_) if request.mode == Mode::Check => {
                self.batch = None;
                self.reset(request.path.clone(), None);
                self.show_cached(&request.path);
                self.trim();
            }
            Ok(listing) => {
                if request.mode == Mode::Refresh {
                    self.reselect = self
                        .entries
                        .get(self.cursor)
                        .map(|entry| entry.path.clone());
                    let path = self.path.clone();
                    self.invalidate(&path);
                }
                self.blocked = false;
                self.error = None;
                self.store(request.path.clone(), listing);
                self.show_cached(&request.path);
                let listing = self.current.as_ref().expect("just stored listing");
                self.batch = Some(Batch {
                    candidates: candidates(listing, self.entries.get(self.cursor), 1)
                        .filter(|(path, _, _)| !self.cache.contains_key(path))
                        .take(PRELOAD_COUNT)
                        .collect(),
                    deadline: now + PRELOAD_TIME,
                    remaining: PRELOAD_COUNT,
                });
                self.trim();
            }
            Err(error) => {
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::InvalidInput
                ) {
                    self.invalidate(&request.path);
                }
                if request.mode == Mode::Refresh && self.current.is_some() {
                    self.stale = true;
                    if let Some(cached) = self.cache.get_mut(&self.path) {
                        cached.stale = true;
                    }
                }
                self.error = Some(if request.mode == Mode::Check {
                    format!("Cannot open directory: {error}")
                } else {
                    error.to_string()
                });
            }
        }
    }
}

fn candidates<'a>(
    listing: &'a Listing,
    highlighted: Option<&'a Entry>,
    depth: u8,
) -> impl Iterator<Item = (PathBuf, DirectoryId, u8)> + 'a {
    highlighted
        .into_iter()
        .chain(
            listing
                .entries
                .iter()
                .filter(move |entry| Some(*entry) != highlighted),
        )
        .filter_map(move |entry| {
            listing
                .preload_identity(&entry.path)
                .map(|id| (entry.path.clone(), id, depth))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::AtomicBool;

    fn measure(path: &Path) -> io::Result<Listing> {
        raccoon_core::explore::listing(path, None, &AtomicBool::new(false), None)
    }

    fn setup() -> (tempfile::TempDir, ExploreState, Instant) {
        let fixture = tempfile::tempdir().unwrap();
        let root = fixture.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("library/caches/nested")).unwrap();
        fs::create_dir(root.join("archive")).unwrap();
        let mut state = ExploreState::new(root.clone());
        let now = Instant::now();
        state.navigate(root.clone(), None);
        let request = state.request.clone().unwrap();
        state.complete(&request, measure(&root), now);
        (fixture, state, now)
    }

    #[test]
    fn back_ignores_an_in_flight_measurement_and_restores_the_parent() {
        let (fixture, mut state, now) = setup();
        let root = &fixture.path().canonicalize().unwrap();
        let library = root.join("library");
        let original = Arc::clone(&state.entries);
        state.open(library.clone());
        let superseded = state.request.clone().unwrap();
        state.navigate(root.clone(), Some(library.clone()));
        assert!(state.request.is_none());
        assert!(!state.loading());
        assert!(Arc::ptr_eq(&state.entries, &original));
        assert_eq!(state.entries[state.cursor].path, library);
        state.complete(&superseded, measure(&library), now);
        assert_eq!(state.path.as_path(), root.as_path());
    }

    #[test]
    fn preload_prefers_the_highlight_and_queues_grandchildren_last() {
        let (fixture, mut state, now) = setup();
        let root = &fixture.path().canonicalize().unwrap();
        let library = root.join("library");
        state.cursor = state
            .entries
            .iter()
            .position(|entry| entry.path == library)
            .unwrap();
        state.refresh();
        let request = state.request.clone().unwrap();
        state.complete(&request, measure(root), now);
        let first = state.next_preload(now).unwrap();
        assert_eq!(first.path, library);
        state.complete_preload(&first, measure(&library).unwrap());
        let second = state.next_preload(now).unwrap();
        assert_eq!(second.path, root.join("archive"));
        let third = state.next_preload(now).unwrap();
        assert_eq!(third.path, library.join("caches"));
        assert_eq!(third.mode, Mode::Preload(2));
        state.complete_preload(&third, measure(&third.path).unwrap());
        assert!(state.next_preload(now).is_none());
        state.open(library.clone());
        let check = state.request.clone().unwrap();
        assert_eq!(check.mode, Mode::Check);
        assert_eq!(state.path.as_path(), root.as_path());
        state.complete(&check, Ok(Listing::default()), now);
        assert_eq!(state.path, library);
    }

    #[test]
    fn refresh_keeps_selection_and_invalidates_descendants() {
        let (fixture, mut state, now) = setup();
        let root = &fixture.path().canonicalize().unwrap();
        let selected = root.join("library");
        state.cursor = state
            .entries
            .iter()
            .position(|entry| entry.path == selected)
            .unwrap();
        state.store(selected.clone(), measure(&selected).unwrap());
        state.refresh();
        let request = state.request.clone().unwrap();
        assert!(state.refreshing());
        assert!(!state.entries.is_empty());
        state.refresh();
        assert_eq!(state.request.as_ref(), Some(&request));
        fs::write(root.join("new"), vec![1; 65536]).unwrap();
        state.complete(&request, measure(root), now);
        assert_eq!(state.entries[state.cursor].path, selected);
        assert!(!state.cache.contains_key(&selected));
        assert!(
            state
                .entries
                .iter()
                .any(|entry| entry.path == root.join("new"))
        );

        state.refresh();
        let failed = state.request.clone().unwrap();
        state.complete(&request, Ok(Listing::default()), now);
        assert_eq!(state.request.as_ref(), Some(&failed));
        state.complete(&failed, Err(io::Error::from(io::ErrorKind::NotFound)), now);
        assert!(state.stale && state.blocked);
        assert!(!state.entries.is_empty());
    }

    #[test]
    fn remeasured_parent_does_not_validate_a_cache_entry_for_an_old_child() {
        let (fixture, mut state, _) = setup();
        let root = fixture.path().canonicalize().unwrap();
        let child = root.join("archive");
        state.store(child.clone(), measure(&child).unwrap());
        fs::rename(&child, root.join("old-archive")).unwrap();
        fs::create_dir(&child).unwrap();
        state.store(root.clone(), measure(&root).unwrap());
        state.show_cached(&root);
        state.open(child.clone());
        assert_eq!(state.request.as_ref().unwrap().mode, Mode::Measure);
        assert!(!state.cache.contains_key(&child));
    }

    #[test]
    fn invalidation_retires_an_overlapping_in_flight_request() {
        let (fixture, mut state, now) = setup();
        let root = fixture.path().canonicalize().unwrap();
        state.refresh();
        let request = state.request.clone().unwrap();
        state.invalidate(&root.join("library"));
        state.complete(&request, Ok(Listing::default()), now);
        assert!(state.request.is_none());
        assert!(state.stale);
        assert!(!state.entries.is_empty());
    }

    #[test]
    fn wide_and_deep_batch_has_bounded_work_and_rows() {
        let (fixture, mut state, now) = setup();
        let root = fixture.path().canonicalize().unwrap();
        for index in 0..20 {
            let directory = root.join(format!("wide-{index:02}"));
            fs::create_dir_all(directory.join("a/b/c")).unwrap();
            for file in 0..16 {
                fs::write(directory.join(format!("file-{file:02}")), b"fixture").unwrap();
            }
        }
        state.refresh();
        let request = state.request.clone().unwrap();
        state.complete(&request, measure(&root), now);
        let mut started = 0;
        let mut peak_rows = 0;
        while let Some(request) = state.next_preload(now) {
            started += 1;
            state.complete_preload(&request, measure(&request.path).unwrap());
            peak_rows = peak_rows.max(
                state
                    .cache
                    .values()
                    .filter(|cached| {
                        cached.listing.identity
                            != state.current.as_ref().and_then(|listing| listing.identity)
                    })
                    .map(|cached| cached.listing.entries.len())
                    .sum::<usize>(),
            );
        }
        eprintln!("wide/deep fixture: {started} work items, {peak_rows} peak speculative rows");
        assert_eq!(started, PRELOAD_COUNT);
        assert!((1..=MAX_ROWS).contains(&peak_rows));
    }

    #[test]
    fn deadline_and_cache_limits_preserve_the_root() {
        let (fixture, mut state, now) = setup();
        let root = &fixture.path().canonicalize().unwrap();
        assert!(state.next_preload(now + PRELOAD_TIME).is_none());
        for i in 0..MAX_LISTINGS * 2 {
            state.store(root.join(i.to_string()), Listing::default());
        }
        state.trim();
        assert_eq!(state.cache.len(), MAX_LISTINGS + 1);
        assert!(state.cache.contains_key(root));
        assert!(!state.cache.contains_key(&root.join("0")));
    }
}
