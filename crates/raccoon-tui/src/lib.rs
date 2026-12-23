//! raccoon's terminal UI: a lazygit-style front end over `raccoon_core`.
//!
//! The TUI always acts with human authority, so it refuses to start unless
//! stdin and stdout are terminals.

mod app;
mod explore_desktop;
mod explore_view;
mod ui;

use std::collections::HashSet;
use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use raccoon_core::Session;
use raccoon_core::docker::{self, DockerUsage};
use raccoon_core::explore::{self, Listing};
use raccoon_core::scan::{self, ScanOptions, ScanReport};
use raccoon_core::size::Progress;
use raccoon_core::util::now;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use ratatui::crossterm::execute;

use crate::app::{App, DialogLine, Effect, Modal, View};
use crate::explore_view::{MAX_ROWS, Mode, Request};
use crate::ui::Theme;
mod keymap;
mod theme_config;

/// Keys arriving this soon after a confirmation opens are ignored, so a
/// burst of typing cannot both open and accept it.
const CONFIRM_GRACE: Duration = Duration::from_millis(300);

/// What the user passed on the command line.
#[derive(Debug, Clone, Default)]
pub struct Options {
    pub filter: String,
    pub roots: Vec<PathBuf>,
    pub min_bytes: u64,
    pub rules: Option<HashSet<String>>,
}

#[derive(Debug, thiserror::Error)]
pub enum TuiError {
    #[error("the TUI needs an interactive terminal; use `raccoon scan` or `--json` instead")]
    NotATerminal,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Runs the TUI until the user quits.
pub fn run(session: Session, options: &Options) -> Result<(), TuiError> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(TuiError::NotATerminal);
    }
    let color = std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
    let mut warnings = Vec::new();
    let keys = read_setting("RACCOON_KEYS", keymap::Keymap::parse, &mut warnings);
    let styling = match theme_config::load(&session.env.config_dir) {
        Ok(styling) => styling.gui,
        Err(error) => {
            warnings.push(format!(
                "{}. Using the default style.",
                raccoon_core::util::sanitize_display(&error)
            ));
            theme_config::Gui::default()
        }
    };
    let palette = if std::env::var_os("RACCOON_THEME").is_some() {
        read_setting("RACCOON_THEME", ui::Palette::parse, &mut warnings)
    } else {
        match styling
            .color_scheme
            .as_deref()
            .map(ui::Palette::parse)
            .transpose()
        {
            Ok(palette) => palette.unwrap_or_default(),
            Err(error) => {
                warnings.push(format!(
                    "config.yaml colorScheme: {error}. Using terminal colors."
                ));
                ui::Palette::default()
            }
        }
    };
    let theme = Theme {
        color,
        palette,
        overrides: styling.theme,
    };
    let mut app = App::new(session, now());
    app.filter.clone_from(&options.filter);
    app.keymap = keys;
    if !warnings.is_empty() {
        app.modal = Some(Modal::Notice {
            title: "TUI settings".to_owned(),
            lines: warnings.into_iter().map(DialogLine::Text).collect(),
        });
    }
    let mut terminal = ratatui::try_init()?;
    // Pasted text arrives as one Paste event instead of keystrokes, so it
    // can never drive the UI.
    let mouse = std::env::var_os("RACCOON_MOUSE").is_some_and(|value| value == "1");
    let result = (if mouse {
        execute!(io::stdout(), EnableMouseCapture)
    } else {
        Ok(())
    })
    .and_then(|()| execute!(io::stdout(), EnableBracketedPaste))
    .map_err(TuiError::from)
    .and_then(|()| event_loop(&mut terminal, app, options, theme));
    let _ = execute!(io::stdout(), DisableBracketedPaste);
    if mouse {
        let _ = execute!(io::stdout(), DisableMouseCapture);
    }
    ratatui::restore();
    result
}

fn read_setting<T: Default>(
    name: &str,
    parse: impl FnOnce(&str) -> Result<T, String>,
    warnings: &mut Vec<String>,
) -> T {
    match std::env::var(name) {
        Ok(value) => match parse(&value) {
            Ok(setting) => return setting,
            Err(error) => warnings.push(format!("{name}: {error}. Using the default.")),
        },
        Err(std::env::VarError::NotUnicode(_)) => {
            warnings.push(format!("{name}: expected text. Using the default."));
        }
        Err(std::env::VarError::NotPresent) => {}
    }
    T::default()
}

struct ScanJob {
    rx: Receiver<(ScanReport, Option<DockerUsage>)>,
    cancel: Arc<AtomicBool>,
}

struct ExploreJob {
    request: Request,
    rx: Receiver<io::Result<Listing>>,
    cancel: Arc<AtomicBool>,
    speculative: Arc<AtomicBool>,
    started_speculative: bool,
}

struct AiRun {
    rx: Receiver<Result<raccoon_ai::SuggestReport, raccoon_ai::AiError>>,
    cancel: Arc<AtomicBool>,
}

/// Background work in flight; starting a job cancels its predecessor.
#[derive(Default)]
struct Jobs {
    scan: Option<ScanJob>,
    explore: Option<ExploreJob>,
    ai: Option<AiRun>,
    inspector: Option<explore_desktop::InspectJob>,
    desktop: Option<Receiver<String>>,
    location: Option<(PathBuf, Receiver<io::Result<PathBuf>>)>,
    volume: Option<(PathBuf, Receiver<io::Result<explore::VolumeUsage>>)>,
}

impl Jobs {
    fn cancel_ai(&mut self) {
        if let Some(job) = self.ai.take() {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn cancel_all(&self) {
        if let Some(job) = &self.scan {
            job.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(job) = &self.explore {
            job.cancel.store(true, Ordering::Relaxed);
        }
        if let Some(job) = &self.ai {
            job.cancel.store(true, Ordering::Relaxed);
        }
    }
}

trait Input {
    fn poll(&mut self, timeout: Duration) -> io::Result<bool>;
    fn read(&mut self) -> io::Result<Event>;
}

struct TerminalInput;

impl Input for TerminalInput {
    fn poll(&mut self, timeout: Duration) -> io::Result<bool> {
        event::poll(timeout)
    }

    fn read(&mut self) -> io::Result<Event> {
        event::read()
    }
}

/// Discards input that arrived while the UI was busy or before a dialog
/// opened, so it cannot answer the dialog.
fn drain_input(input: &mut impl Input) -> io::Result<()> {
    while input.poll(Duration::ZERO)? {
        input.read()?;
    }
    Ok(())
}

fn next_effect(
    app: &mut App,
    input: &mut impl Input,
    confirm_opened: &mut Option<Instant>,
    clock: impl Fn() -> Instant,
    wall_clock: impl FnOnce() -> i64,
) -> io::Result<Effect> {
    if !input.poll(Duration::from_millis(100))? {
        return Ok(Effect::None);
    }
    let event = input.read()?;
    if let Event::Mouse(mouse) = event {
        if app.modal.is_some() {
            return Ok(Effect::None);
        }
        let key = match mouse.kind {
            MouseEventKind::ScrollUp => Some(KeyCode::Up),
            MouseEventKind::ScrollDown => Some(KeyCode::Down),
            MouseEventKind::Down(MouseButton::Left) if mouse.row == 0 => {
                ui::tab_at(app, mouse.column)
                    .and_then(|index| char::from_digit(u32::try_from(index + 1).ok()?, 10))
                    .map(KeyCode::Char)
            }
            _ => None,
        };
        return Ok(key.map_or(Effect::None, |key| {
            app.on_key(KeyEvent::new(key, KeyModifiers::NONE))
        }));
    }
    let Event::Key(key) = event else {
        return Ok(Effect::None);
    };
    if key.kind != KeyEventKind::Press
        || confirm_opened.is_some_and(|opened| clock().duration_since(opened) < CONFIRM_GRACE)
    {
        return Ok(Effect::None);
    }

    app.now = wall_clock();
    let effect = app.on_key(key);
    match (&app.modal, *confirm_opened) {
        (Some(Modal::Confirm(_)), None) => {
            drain_input(input)?;
            *confirm_opened = Some(clock());
        }
        (Some(Modal::Confirm(_)), Some(_)) => {}
        _ => *confirm_opened = None,
    }
    Ok(effect)
}

fn run_and_drain(app: &mut App, op: app::Op, input: &mut impl Input) -> io::Result<Effect> {
    let next = app.run(op);
    drain_input(input)?;
    Ok(next)
}

fn desktop_effect(effect: &Effect, app: &mut App, jobs: &mut Jobs) -> bool {
    match effect {
        Effect::PreviewPath(path, identity) => app.preview(path, identity),
        Effect::CopyPath(path) if jobs.desktop.is_none() => {
            jobs.desktop = Some(explore_desktop::start(path.clone(), true));
        }
        Effect::RevealPath(path) if jobs.desktop.is_none() => {
            jobs.desktop = Some(explore_desktop::start(path.clone(), false));
        }
        Effect::CopyDuplicateExport(text) => {
            jobs.desktop
                .get_or_insert_with(|| explore_desktop::copy_export(text.clone()));
        }
        _ => return false,
    }
    true
}

fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    mut app: App,
    options: &Options,
    theme: Theme,
) -> Result<(), TuiError> {
    let mut jobs = Jobs::default();
    let mut confirm_opened: Option<Instant> = None;
    let mut input = TerminalInput;
    start_scan(&mut app, &mut jobs, options);
    loop {
        poll_jobs(&mut app, &mut jobs);
        terminal.draw(|frame| ui::render(frame, &app, theme))?;

        let effect = next_effect(&mut app, &mut input, &mut confirm_opened, Instant::now, now)?;
        if desktop_effect(&effect, &mut app, &mut jobs) {
            continue;
        }
        match effect {
            Effect::None
            | Effect::Explore(_)
            | Effect::CopyPath(_)
            | Effect::RevealPath(_)
            | Effect::CopyDuplicateExport(_)
            | Effect::PreviewPath(..) => {}
            Effect::JumpPath(path) => {
                let origin = app.explore.path.clone();
                let home = app.session.env.home.clone();
                let start = origin.clone();
                let (tx, rx) = mpsc::channel();
                thread::spawn(move || {
                    let path = if path == std::path::Path::new("~") {
                        home
                    } else if let Ok(relative) = path.strip_prefix("~") {
                        home.join(relative)
                    } else {
                        start.join(path)
                    };
                    let result = path.canonicalize().and_then(|path| {
                        explore::validate_directory(&path, None)?;
                        Ok(path)
                    });
                    let _ = tx.send(result);
                });
                jobs.location = Some((origin, rx));
            }
            Effect::VolumeUsage(path) => {
                let origin = path.clone();
                let (send, receive) = mpsc::channel();
                thread::spawn(move || {
                    let _ = send.send(explore::volume_usage(&path));
                });
                jobs.volume = Some((origin, receive));
            }
            Effect::Quit => {
                jobs.cancel_all();
                return Ok(());
            }
            Effect::Scan => start_scan(&mut app, &mut jobs, options),
            Effect::CancelScan => {
                if let Some(job) = jobs.scan.take() {
                    job.cancel.store(true, Ordering::Relaxed);
                }
                app.scanning = false;
                app.set_status(&format!(
                    "Scan cancelled; results may be incomplete. Press {} to scan again.",
                    app.keymap.label('r')
                ));
            }
            Effect::AskAi => {
                if let Some(job) = app.start_ai() {
                    let cancel = Arc::new(AtomicBool::new(false));
                    let flag = Arc::clone(&cancel);
                    let (tx, rx) = mpsc::channel();
                    thread::spawn(move || {
                        let _ = tx.send(job.run(&flag));
                    });
                    jobs.ai = Some(AiRun { rx, cancel });
                }
            }
            Effect::CancelAi => {
                // Kills a CLI backend; an on-device request is abandoned and
                // finishes unseen in the background.
                jobs.cancel_ai();
                app.on_ai_cancelled();
            }
            Effect::Run(op) => {
                let doing = match &op {
                    app::Op::Remove(_) => "Removing items…",
                    app::Op::Approve(_) => "Approving and removing items…",
                    app::Op::Reject(_) => "Rejecting items…",
                    app::Op::Restore(_) => "Putting items back…",
                    app::Op::ForgetHistory(_) => "Updating history…",
                    app::Op::TrashCopies(_) => "Verifying and moving copies to Trash…",
                };
                app.modal = Some(Modal::Notice {
                    title: doing.to_owned(),
                    lines: vec![DialogLine::Text("This can take a moment.".to_owned())],
                });
                terminal.draw(|frame| ui::render(frame, &app, theme))?;
                let next = run_and_drain(&mut app, op, &mut input)?;
                if next == Effect::Scan {
                    start_scan(&mut app, &mut jobs, options);
                }
            }
        }
    }
}

mod duplicate_view;

fn poll_jobs(app: &mut App, jobs: &mut Jobs) {
    app.duplicates.poll();
    if let Some(job) = &jobs.ai {
        let result = match job.rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Disconnected) => Some(Err(raccoon_ai::AiError::Backend {
                backend: "AI",
                message: "the request stopped unexpectedly".to_owned(),
            })),
            Err(TryRecvError::Empty) => None,
        };
        if let Some(result) = result {
            app.on_ai_done(result);
            jobs.ai = None;
        }
    }
    if let Some(job) = &jobs.scan {
        match job.rx.try_recv() {
            Ok((report, docker)) => {
                app.docker = docker;
                app.now = now();
                app.on_scan_done(&report);
                jobs.scan = None;
            }
            Err(TryRecvError::Disconnected) => {
                app.scanning = false;
                app.set_status(&format!(
                    "The scan stopped unexpectedly. Press {} to try again.",
                    app.keymap.label('r')
                ));
                jobs.scan = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }
    if let Some((origin, job)) = &jobs.location {
        match job.try_recv() {
            Err(TryRecvError::Empty) => {}
            result => {
                if app.view == View::Explore && app.explore.path == *origin && app.modal.is_none() {
                    match result {
                        Ok(Ok(path)) => app.explore.navigate(path, None),
                        Ok(Err(error)) => app.set_status(&format!("Cannot open location: {error}")),
                        Err(_) => app.set_status("Location lookup stopped."),
                    }
                }
                jobs.location = None;
            }
        }
    }
    if let Some((origin, job)) = &jobs.volume {
        match job.try_recv() {
            Err(TryRecvError::Empty) => {}
            result => {
                if app.view == View::Explore && app.explore.path == *origin && app.modal.is_none() {
                    match result {
                        Ok(Ok(usage)) => app.show_volume(usage),
                        Ok(Err(error)) => {
                            app.set_status(&format!("Cannot read filesystem usage: {error}"));
                        }
                        Err(_) => app.set_status("Filesystem usage lookup stopped."),
                    }
                }
                jobs.volume = None;
            }
        }
    }
    explore_desktop::poll_inspector(app, &mut jobs.inspector);
    if let Some(job) = &jobs.desktop
        && let Ok(message) = job.try_recv()
    {
        app.set_status(&message);
        jobs.desktop = None;
    }
    poll_explore(app, &mut jobs.explore, Instant::now());
}

fn poll_explore(app: &mut App, active: &mut Option<ExploreJob>, now: Instant) {
    let state = &mut app.explore;
    let desired = state.request.clone();
    let visible = app.view == View::Explore;
    if let Some(job) = active {
        if job.speculative.load(Ordering::Relaxed) {
            if let Some(request) = desired.as_ref().filter(|request| {
                request.mode == Mode::Measure
                    && request.path == job.request.path
                    && request.expected == job.request.expected
                    && !job.cancel.load(Ordering::Relaxed)
            }) {
                job.request = request.clone();
                job.speculative.store(false, Ordering::Relaxed);
            } else if desired.is_some()
                || !visible
                || state
                    .preload_deadline()
                    .is_none_or(|deadline| deadline <= now)
            {
                job.cancel.store(true, Ordering::Relaxed);
            }
        } else if desired.as_ref() != Some(&job.request) {
            job.cancel.store(true, Ordering::Relaxed);
        }
        let result = match job.rx.try_recv() {
            Ok(result) => result,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => {
                Err(io::Error::other("measuring stopped unexpectedly"))
            }
        };
        if !job.cancel.load(Ordering::Relaxed) {
            if job.speculative.load(Ordering::Relaxed) {
                if let Ok(listing) = result {
                    state.complete_preload(&job.request, listing);
                }
            } else if !(job.started_speculative
                && matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock))
            {
                state.complete(&job.request, result, now);
            }
        }
        *active = None;
    }

    if visible && let Some(request) = state.request.clone().or_else(|| state.next_preload(now)) {
        *active = Some(start_explore(request));
    }
}

fn start_scan(app: &mut App, jobs: &mut Jobs, options: &Options) {
    jobs.cancel_ai();
    app.asking = None;
    if let Some(job) = jobs.scan.take() {
        job.cancel.store(true, Ordering::Relaxed);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let progress = Arc::new(Progress::default());
    app.progress = Arc::clone(&progress);
    app.scanning = true;
    let env = app.session.env.clone();
    let catalog = app.session.catalog.clone();
    let opts = ScanOptions {
        roots: options.roots.clone(),
        min_bytes: options.min_bytes,
        rules: options.rules.clone(),
        cancel: Arc::clone(&cancel),
        progress,
    };
    let (tx, rx) = mpsc::channel();
    let full = opts.roots.is_empty() && opts.rules.as_ref().is_none_or(HashSet::is_empty);
    let probe_cancel = Arc::clone(&cancel);
    thread::spawn(move || {
        let result = docker::alongside(
            full.then_some(|| {
                Some(
                    docker::usage(&probe_cancel).unwrap_or_else(|| DockerUsage::Unavailable {
                        reason: "Docker command is not installed.".to_owned(),
                    }),
                )
            }),
            || scan::scan(&env, &catalog, &opts),
        );
        let _ = tx.send(result);
    });
    jobs.scan = Some(ScanJob { rx, cancel });
}

fn start_explore(request: Request) -> ExploreJob {
    let cancel = Arc::new(AtomicBool::new(false));
    let started_speculative = matches!(request.mode, Mode::Preload(_));
    let speculative = Arc::new(AtomicBool::new(started_speculative));
    let (tx, rx) = mpsc::channel();
    let target = request.clone();
    let flag = Arc::clone(&cancel);
    let background = Arc::clone(&speculative);
    thread::spawn(move || {
        let result = if target.mode == Mode::Check {
            explore::validate_directory(&target.path, target.expected).map(|()| Listing::default())
        } else if target.mode == Mode::Files {
            explore::search_files(
                &target.path,
                None,
                500,
                &flag,
                target.order,
                |path, bytes, modified| target.filter.matches(path, false, bytes, modified),
            )
            .map(|report| {
                let mut listing = Listing::default();
                listing.entries = report.entries.into();
                listing.incomplete = report.incomplete;
                listing
            })
        } else {
            explore::listing(
                &target.path,
                target.expected,
                &flag,
                Some((&background, MAX_ROWS)),
            )
        };
        let _ = tx.send(result);
    });
    ExploreJob {
        request,
        rx,
        cancel,
        speculative,
        started_speculative,
    }
}

#[cfg(test)]
mod tests;
