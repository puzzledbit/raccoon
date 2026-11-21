//! raccoon's terminal UI: a lazygit-style front end over `raccoon_core`.
//!
//! The TUI always acts with human authority, so it refuses to start unless
//! stdin and stdout are terminals.

mod app;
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
use raccoon_core::explore::{self, Entry};
use raccoon_core::scan::{self, ScanOptions, ScanReport};
use raccoon_core::size::Progress;
use raccoon_core::util::now;
use ratatui::crossterm::event::{
    self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind,
};
use ratatui::crossterm::execute;

use crate::app::{App, DialogLine, Effect, Modal};
use crate::ui::Theme;

/// Keys arriving this soon after a confirmation opens are ignored, so a
/// burst of typing cannot both open and accept it.
const CONFIRM_GRACE: Duration = Duration::from_millis(300);

/// What the user passed on the command line.
#[derive(Debug, Clone, Default)]
pub struct Options {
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
    let theme = Theme {
        color: std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty()),
    };
    let mut terminal = ratatui::try_init()?;
    // Pasted text arrives as one Paste event instead of keystrokes, so it
    // can never drive the UI.
    let result = execute!(io::stdout(), EnableBracketedPaste)
        .map_err(TuiError::from)
        .and_then(|()| event_loop(&mut terminal, App::new(session, now()), options, theme));
    let _ = execute!(io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    result
}

struct ScanJob {
    rx: Receiver<ScanReport>,
    cancel: Arc<AtomicBool>,
}

struct ExploreJob {
    path: PathBuf,
    rx: Receiver<io::Result<Vec<Entry>>>,
    cancel: Arc<AtomicBool>,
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
    let Event::Key(key) = input.read()? else {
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
        match effect {
            Effect::None => {}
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
                app.set_status("Scan cancelled; results may be incomplete. Press r to scan again.");
            }
            Effect::Explore(path) => start_explore(&mut jobs, path),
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

fn poll_jobs(app: &mut App, jobs: &mut Jobs) {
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
            Ok(report) => {
                app.now = now();
                app.on_scan_done(&report);
                jobs.scan = None;
            }
            Err(TryRecvError::Disconnected) => {
                app.scanning = false;
                app.set_status("The scan stopped unexpectedly. Press r to try again.");
                jobs.scan = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }
    if let Some(job) = &jobs.explore {
        let result = match job.rx.try_recv() {
            Ok(result) => Some(result),
            Err(TryRecvError::Disconnected) => {
                Some(Err(io::Error::other("measuring stopped unexpectedly")))
            }
            Err(TryRecvError::Empty) => None,
        };
        if let Some(result) = result {
            app.on_explore_done(&job.path, result);
            jobs.explore = None;
        }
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
    thread::spawn(move || {
        let _ = tx.send(scan::scan(&env, &catalog, &opts));
    });
    jobs.scan = Some(ScanJob { rx, cancel });
}

/// Measures `path` in the background, cancelling any earlier measurement.
fn start_explore(jobs: &mut Jobs, path: PathBuf) {
    if let Some(job) = jobs.explore.take() {
        job.cancel.store(true, Ordering::Relaxed);
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let target = path.clone();
    let flag = Arc::clone(&cancel);
    thread::spawn(move || {
        // The receiver is gone if the user moved on; that is fine.
        let _ = tx.send(explore::children(&target, &Progress::default(), &flag));
    });
    jobs.explore = Some(ExploreJob { path, rx, cancel });
}

#[cfg(test)]
mod tests;
