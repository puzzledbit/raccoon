//! TUI tests: rendered snapshots at two terminal sizes, style checks, and
//! key handling and operations against a real session in a temporary home.

use std::fs;
use std::path::Path;

use raccoon_core::exec::Actor;
use raccoon_core::plan::{Plan, Selection};
use raccoon_core::scan::{self, ScanOptions};
use raccoon_core::{Env, Session};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::Modifier;

use crate::app::{App, Effect, Modal, Pane, View};
use crate::ui::{self, Theme};

/// Fixed clock (2027-01-15) so ages and history timestamps are stable.
const NOW: i64 = 1_800_000_000;

struct Fixture {
    _dir: tempfile::TempDir,
    app: App,
}

fn write(home: &Path, rel: &str, bytes: usize) {
    let p = home.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, vec![1u8; bytes]).unwrap();
}

/// A home with a JS project (auto), a Python venv (ask) and a Rust target
/// (auto), scanned synchronously.
fn fixture() -> Fixture {
    fixture_with(&[])
}

fn fixture_with(extra: &[(&str, usize)]) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().canonicalize().unwrap();
    fs::create_dir_all(home.join(".config/raccoon")).unwrap();
    fs::write(
        home.join(".config/raccoon/config.toml"),
        "[policy]\nrecent_window = \"0s\"\n",
    )
    .unwrap();
    write(&home, "code/web/package.json", 10);
    write(&home, "code/web/node_modules/dep/index.js", 300_000);
    write(&home, "code/api/pyproject.toml", 10);
    write(&home, "code/api/.venv/lib/site.py", 200_000);
    write(&home, "code/app/Cargo.toml", 10);
    write(&home, "code/app/target/debug/app", 100_000);
    for (rel, bytes) in extra {
        write(&home, rel, *bytes);
    }
    age_everything(&home);

    let mut env = Env::with_home(&home).unwrap();
    env.isolated = true;
    let session = Session::load(env).unwrap();
    let mut app = App::new(session, NOW);
    rescan(&mut app);
    Fixture { _dir: dir, app }
}

/// Sets every file and directory to 30 days before the fixed clock, so ages
/// shown in snapshots do not depend on when the tests run.
fn age_everything(dir: &Path) {
    let time = std::time::UNIX_EPOCH
        + std::time::Duration::from_secs(u64::try_from(NOW - 30 * 86_400).unwrap());
    for entry in fs::read_dir(dir).unwrap().flatten() {
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            age_everything(&path);
        }
        fs::File::open(&path).unwrap().set_modified(time).unwrap();
    }
    fs::File::open(dir).unwrap().set_modified(time).unwrap();
}

fn rescan(app: &mut App) {
    let report = scan::scan(
        &app.session.env,
        &app.session.catalog,
        &ScanOptions::default(),
    );
    app.on_scan_done(&report);
}

fn press(app: &mut App, code: KeyCode, modifiers: KeyModifiers) -> Effect {
    let effect = app.on_key(KeyEvent::new(code, modifiers));
    // Behave like the event loop: run confirmed operations and rescans.
    match effect {
        Effect::Run(op) => {
            if app.run(op) == Effect::Scan {
                rescan(app);
            }
            Effect::None
        }
        other => other,
    }
}

fn key(app: &mut App, code: KeyCode) -> Effect {
    press(app, code, KeyModifiers::NONE)
}

fn keys(app: &mut App, codes: &str) {
    for c in codes.chars() {
        key(app, KeyCode::Char(c));
    }
}

fn draw(app: &App, width: u16, height: u16, color: bool) -> Terminal<TestBackend> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|f| ui::render(f, app, Theme { color }))
        .unwrap();
    terminal
}

fn render(app: &App, width: u16, height: u16) -> String {
    format!("{}", draw(app, width, height, false).backend())
}

fn snapshot(name: &str, app: &App) {
    for (w, h) in [(80, 24), (160, 48)] {
        insta::assert_snapshot!(format!("{name}_{w}x{h}"), render(app, w, h));
    }
}

fn row_of(app: &App, rule: &str) -> usize {
    app.visible()
        .iter()
        .position(|&i| app.rows[i].item.rule_id == rule)
        .unwrap()
}

fn exists(app: &App, rel: &str) -> bool {
    app.session.env.home.join(rel).exists()
}

// ------------------------------------------------------------ snapshots ----

#[test]
fn clean_view_snapshots() {
    let f = fixture();
    snapshot("clean", &f.app);
}

#[test]
fn selection_and_two_group_confirm_snapshots() {
    let mut f = fixture();
    keys(&mut f.app, "a");
    f.app.cursor = row_of(&f.app, "python-venv");
    keys(&mut f.app, " ");
    snapshot("clean_selected", &f.app);
    keys(&mut f.app, "d");
    snapshot("confirm", &f.app);
}

#[test]
fn long_and_wide_paths_are_shortened_from_the_left() {
    let deep = format!(
        "{}/package.json",
        "very-long-directory-name/".repeat(8) + "ウェブアプリ🦝"
    );
    let modules = deep.replace("package.json", "node_modules/x.js");
    let mut f = fixture_with(&[(&deep, 10), (&modules, 400_000)]);
    snapshot("long_paths", &f.app);
    keys(&mut f.app, "ad");
    snapshot("long_paths_confirm", &f.app);
}

#[test]
fn long_selection_keeps_safety_lines_visible_at_80x24() {
    let projects: Vec<(String, usize)> = (0..25)
        .flat_map(|n| {
            [
                (format!("many/p{n:02}/package.json"), 10),
                (format!("many/p{n:02}/node_modules/x.js"), 50_000 + n * 1000),
            ]
        })
        .collect();
    let extra: Vec<(&str, usize)> = projects.iter().map(|(p, b)| (p.as_str(), *b)).collect();
    let mut f = fixture_with(&extra);
    keys(&mut f.app, "a");
    f.app.cursor = row_of(&f.app, "python-venv");
    keys(&mut f.app, " /many");
    key(&mut f.app, KeyCode::Enter);
    keys(&mut f.app, "d");
    let screen = render(&f.app, 80, 24);
    for needle in [
        "Delete permanently",
        "Move to Trash",
        "Total: 28 items",
        "1 item needs your approval",
        "hidden by the current filter",
        "y to confirm",
    ] {
        assert!(screen.contains(needle), "{needle} not visible:\n{screen}");
    }
}

#[test]
fn help_explore_and_empty_views_snapshots() {
    let mut f = fixture();
    keys(&mut f.app, "?");
    snapshot("help", &f.app);
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "3");
    snapshot("pending_empty", &f.app);
    keys(&mut f.app, "4");
    snapshot("history_empty", &f.app);

    let code = f.app.session.env.home.join("code");
    let effect = key(&mut f.app, KeyCode::Char('2'));
    assert!(matches!(effect, Effect::Explore(_)));
    let home = f.app.session.env.home.clone();
    f.app.on_explore_done(&home, explore(&home));
    f.app.explore.cursor = f
        .app
        .explore
        .entries
        .iter()
        .position(|e| e.path == code)
        .unwrap();
    assert_eq!(
        key(&mut f.app, KeyCode::Enter),
        Effect::Explore(code.clone())
    );
    f.app.on_explore_done(&code, explore(&code));
    snapshot("explore", &f.app);
}

fn explore(dir: &Path) -> std::io::Result<Vec<raccoon_core::explore::Entry>> {
    raccoon_core::explore::children(
        dir,
        &raccoon_core::size::Progress::default(),
        &std::sync::atomic::AtomicBool::new(false),
    )
}

/// Queues the venv for approval through the agent path.
fn queue_for_approval(app: &mut App) {
    let session = &app.session;
    let items = scan::scan(&session.env, &session.catalog, &ScanOptions::default()).items;
    let plan = Plan::build(
        &session.env,
        &session.config,
        &session.policy().unwrap(),
        &items,
        &Selection::All,
        app.now,
    )
    .unwrap();
    session
        .apply(&plan, &Actor::agent("claude-code"), false, app.now)
        .unwrap();
    rescan(app);
}

#[test]
fn pending_and_history_snapshots() {
    let mut f = fixture();
    queue_for_approval(&mut f.app);
    keys(&mut f.app, "3");
    assert_eq!(f.app.pending.entries.len(), 1);
    snapshot("pending", &f.app);
    keys(&mut f.app, "d");
    snapshot("pending_confirm", &f.app);
    keys(&mut f.app, "y");
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "4");
    // Operation ids depend on the process id; mask them for the snapshot.
    let mut screen = render(&f.app, 160, 48);
    for op in &f.app.history.ops {
        screen = screen.replace(&op.op_id, &"#".repeat(op.op_id.len()));
    }
    insta::assert_snapshot!("history_160x48", screen);
}

#[test]
fn too_small_terminal_shows_a_message() {
    let f = fixture();
    let screen = render(&f.app, 60, 15);
    assert!(screen.contains("Terminal too small: 60x15"), "{screen}");
    let _ = render(&f.app, 1, 1);
}

// --------------------------------------------------------------- styles ----

fn row_text(buffer: &Buffer, y: u16) -> String {
    (0..buffer.area.width)
        .map(|x| buffer[(x, y)].symbol())
        .collect()
}

fn find_row(buffer: &Buffer, needle: &str) -> u16 {
    (0..buffer.area.height)
        .find(|&y| row_text(buffer, y).contains(needle))
        .unwrap_or_else(|| panic!("{needle} not on screen"))
}

#[test]
fn only_the_focused_pane_has_the_strong_highlight() {
    let mut f = fixture();
    let terminal = draw(&f.app, 160, 48, false);
    let buffer = terminal.backend().buffer();
    let item_row = find_row(buffer, "296.0 KiB regenerable");
    let cell = &buffer[(40, item_row)];
    assert!(
        cell.modifier.contains(Modifier::REVERSED),
        "focused items cursor is reversed"
    );
    let all_row = find_row(buffer, "All ");
    assert!(!buffer[(2, all_row)].modifier.contains(Modifier::REVERSED));
    assert!(
        row_text(buffer, 1).contains("▶ Items"),
        "focused pane is marked"
    );

    key(&mut f.app, KeyCode::Char('h'));
    assert_eq!(f.app.pane, Pane::Categories);
    let terminal = draw(&f.app, 160, 48, false);
    let buffer = terminal.backend().buffer();
    assert!(
        buffer[(2, find_row(buffer, "All "))]
            .modifier
            .contains(Modifier::REVERSED)
    );
    assert!(row_text(buffer, 1).contains("▶ Categories"));
}

#[test]
fn text_is_readable_without_color() {
    let f = fixture();
    let screen = render(&f.app, 160, 48);
    for word in ["regenerable", "redownloadable", "auto", "ask", "≈"] {
        assert!(screen.contains(word), "{word} missing:\n{screen}");
    }
}

// ------------------------------------------------------------ behaviour ----

#[test]
fn navigation_moves_and_clamps() {
    let mut f = fixture();
    let n = f.app.visible().len();
    assert_eq!(n, 3);
    keys(&mut f.app, "jjjjj");
    assert_eq!(f.app.cursor, n - 1);
    keys(&mut f.app, "g");
    assert_eq!(f.app.cursor, 0);
    keys(&mut f.app, "G");
    assert_eq!(f.app.cursor, n - 1);
    key(&mut f.app, KeyCode::Tab);
    assert_eq!(f.app.pane, Pane::Categories);
    keys(&mut f.app, "j");
    assert!(f.app.category.is_some());
    assert_eq!(f.app.cursor, 0, "changing category resets the cursor");
    assert!(f.app.visible().len() < n);
    keys(&mut f.app, "l");
    assert_eq!(f.app.pane, Pane::Items);
}

#[test]
fn never_items_cannot_be_selected() {
    let mut f = fixture();
    let repo = f.app.session.env.home.join("code/app");
    for args in [&["init", "-q"][..], &["add", "target/debug/app"][..]] {
        assert!(
            std::process::Command::new("git")
                .args(args)
                .current_dir(&repo)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .status()
                .unwrap()
                .success()
        );
    }
    rescan(&mut f.app);
    f.app.cursor = row_of(&f.app, "cargo-target");
    keys(&mut f.app, " ");
    assert!(f.app.selected.is_empty());
    assert!(f.app.status.contains("tracked by git"), "{}", f.app.status);
    keys(&mut f.app, "d");
    assert!(f.app.modal.is_none(), "d on a never item opens nothing");
}

#[test]
fn only_a_plain_y_confirms() {
    let mut f = fixture();
    for cancel in [KeyCode::Char('n'), KeyCode::Enter, KeyCode::Char('Y')] {
        keys(&mut f.app, "ad");
        assert!(matches!(f.app.modal, Some(Modal::Confirm(_))));
        key(&mut f.app, cancel);
        assert!(f.app.modal.is_none());
        assert!(exists(&f.app, "code/web/node_modules"));
    }
    keys(&mut f.app, "d");
    press(&mut f.app, KeyCode::Char('y'), KeyModifiers::CONTROL);
    assert!(
        exists(&f.app, "code/web/node_modules"),
        "ctrl-y must not confirm"
    );
    assert_eq!(f.app.status, "Cancelled; nothing changed.");

    keys(&mut f.app, "dy");
    assert!(matches!(&f.app.modal, Some(Modal::Notice { title, .. }) if title == "Done"));
    assert!(!exists(&f.app, "code/web/node_modules"));
    assert!(!exists(&f.app, "code/app/target"));
    assert!(
        exists(&f.app, "code/api/.venv"),
        "ask items are not auto-selected"
    );
    assert_eq!(f.app.rows.len(), 1);
    assert_eq!(f.app.history.ops.len(), 1);
    assert_eq!(f.app.history.ops[0].actor, Actor::Human);
}

#[test]
fn status_messages_clear_on_the_next_key() {
    let mut f = fixture();
    keys(&mut f.app, "dn");
    assert_eq!(f.app.status, "Cancelled; nothing changed.");
    keys(&mut f.app, "j");
    assert_eq!(f.app.status, "");
    assert!(render(&f.app, 80, 24).contains("≈"), "totals are back");
}

#[test]
fn remove_without_selection_uses_the_highlighted_item() {
    let mut f = fixture();
    f.app.cursor = row_of(&f.app, "cargo-target");
    keys(&mut f.app, "dy");
    assert!(!exists(&f.app, "code/app/target"));
    assert!(exists(&f.app, "code/web/node_modules"));
}

#[test]
fn confirm_mentions_selected_items_hidden_by_the_filter() {
    let mut f = fixture();
    keys(&mut f.app, "a/target");
    key(&mut f.app, KeyCode::Enter);
    keys(&mut f.app, "d");
    let Some(Modal::Confirm(confirm)) = &f.app.modal else {
        panic!("no confirm");
    };
    let text = format!("{:?}", confirm.lines);
    assert!(
        text.contains("1 item is hidden by the current filter"),
        "{text}"
    );
}

#[test]
fn ask_items_go_to_trash_and_can_be_restored_from_history() {
    let mut f = fixture();
    f.app.cursor = row_of(&f.app, "python-venv");
    keys(&mut f.app, " dy");
    assert!(!exists(&f.app, "code/api/.venv"));
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "4uy");
    assert!(exists(&f.app, "code/api/.venv/lib/site.py"));
    assert!(
        f.app.rows.iter().any(|r| r.item.rule_id == "python-venv"),
        "restore rescans"
    );
    // The restore operation itself offers nothing to put back.
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "gu");
    assert!(f.app.modal.is_none());
    assert_eq!(f.app.status, "Nothing in this operation can be restored.");
}

#[test]
fn approving_from_pending_removes_and_refreshes_clean() {
    let mut f = fixture();
    queue_for_approval(&mut f.app);
    keys(&mut f.app, "3dy");
    assert!(!exists(&f.app, "code/api/.venv"));
    assert_eq!(f.app.pending.entries.len(), 0);
    assert!(
        !f.app.rows.iter().any(|r| r.item.rule_id == "python-venv"),
        "Clean is rescanned"
    );
}

#[test]
fn filter_sort_and_escape() {
    let mut f = fixture();
    keys(&mut f.app, "/venv");
    key(&mut f.app, KeyCode::Enter);
    assert_eq!(f.app.visible().len(), 1);
    key(&mut f.app, KeyCode::Esc);
    assert_eq!(f.app.visible().len(), 3, "Esc clears the filter");
    keys(&mut f.app, "oo");
    let first = &f.app.rows[f.app.visible()[0]];
    assert_eq!(
        first.item.risk,
        raccoon_core::Risk::Regenerable,
        "risk sort is lowest first"
    );
}

#[test]
fn explore_goes_up_to_the_previous_directory_and_ignores_stale_results() {
    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    let code = home.join("code");
    key(&mut f.app, KeyCode::Char('2'));
    f.app.on_explore_done(&home, explore(&home));
    f.app.explore.cursor = f
        .app
        .explore
        .entries
        .iter()
        .position(|e| e.path == code)
        .unwrap();
    key(&mut f.app, KeyCode::Enter);
    // A late result for the previous directory is ignored.
    f.app.on_explore_done(&home, Ok(Vec::new()));
    assert!(f.app.explore.loading);
    f.app.on_explore_done(&code, explore(&code));
    assert_eq!(
        key(&mut f.app, KeyCode::Backspace),
        Effect::Explore(home.clone())
    );
    f.app.on_explore_done(&home, explore(&home));
    assert_eq!(
        f.app.explore.entries[f.app.explore.cursor].path, code,
        "cursor returns to code/"
    );
}

#[test]
fn quit_and_cancel() {
    let mut f = fixture();
    f.app.scanning = true;
    assert_eq!(key(&mut f.app, KeyCode::Esc), Effect::CancelScan);
    assert_eq!(key(&mut f.app, KeyCode::Char('q')), Effect::Quit);
    assert_eq!(
        f.app
            .on_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)),
        Effect::Quit
    );
    assert_eq!(f.app.view, View::Clean);
}
