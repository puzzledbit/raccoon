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

use crate::app::{App, Effect, Line, Modal, Pane, View};
use crate::ui::{self, Theme};

/// Fixed clock (2027-01-15) so ages and history timestamps are stable.
const NOW: i64 = 1_800_000_000;

#[test]
fn storage_overview_is_available_at_both_terminal_sizes() {
    let mut f = fixture();
    key(&mut f.app, KeyCode::Char('0'));
    for (width, height) in [(80, 24), (160, 48)] {
        let screen = render(&f.app, width, height);
        assert!(screen.contains("Your storage"));
        assert!(screen.contains("Trash"));
    }
    key(&mut f.app, KeyCode::Esc);
    assert!(f.app.modal.is_none());
}

#[test]
fn personal_preview_dispatch_and_keep_do_not_remove_files() {
    let mut f = fixture_with(&[("Downloads/holiday.mp4", 1_100_000)]);
    let index = f
        .app
        .rows
        .iter()
        .position(|r| r.item.path.ends_with("holiday.mp4"))
        .unwrap();
    f.app.pane = Pane::Items;
    f.app.cursor = f
        .app
        .visible()
        .iter()
        .position(|line| matches!(line,Line::Item(i) if *i==index))
        .unwrap();
    let item = f.app.rows[index].item.clone();
    assert_eq!(
        key(&mut f.app, KeyCode::Char('p')),
        Effect::PreviewPath(item.path.clone(), item.identity)
    );
    assert_eq!(key(&mut f.app, KeyCode::Char('K')), Effect::Scan);
    assert!(item.path.exists());
    rescan(&mut f.app);
    let row = f
        .app
        .rows
        .iter()
        .find(|r| r.item.path == item.path)
        .unwrap();
    assert_eq!(row.action, raccoon_core::config::Action::Never);
}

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
    let mut report = scan::scan(
        &app.session.env,
        &app.session.catalog,
        &ScanOptions::default(),
    );
    // Allocated sizes differ between file systems (ext4 also counts the
    // directories' blocks), so snapshots use the files' lengths instead.
    for item in &mut report.items {
        item.bytes = apparent_size(&item.path);
    }
    app.on_scan_done(&report);
}

fn apparent_size(path: &Path) -> u64 {
    let meta = fs::symlink_metadata(path).unwrap();
    if meta.is_dir() {
        fs::read_dir(path)
            .unwrap()
            .flatten()
            .map(|e| apparent_size(&e.path()))
            .sum()
    } else {
        meta.len()
    }
}

/// The item on line `pos` of the item pane.
fn item_at(app: &App, pos: usize) -> usize {
    match app.visible()[pos] {
        Line::Item(i) | Line::Member(i, _) => i,
        Line::Group(_) => panic!("line {pos} is a group"),
    }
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

#[test]
fn custom_bindings_drive_the_view_and_leave_dialog_input_alone() {
    let mut f = fixture();
    f.app.keymap = crate::keymap::Keymap::parse("down=],refresh=.,filter=;").unwrap();
    let before = f.app.cursor;
    keys(&mut f.app, "j");
    assert_eq!(f.app.cursor, before);
    keys(&mut f.app, "]");
    assert_eq!(f.app.cursor, before + 1);
    let screen = render(&f.app, 120, 24);
    assert!(screen.contains("Filter ⟨;⟩"));
    keys(&mut f.app, "?/sort");
    assert!(render(&f.app, 120, 24).contains("o  ."));
    key(&mut f.app, KeyCode::Esc);
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, ";]");
    assert!(matches!(&f.app.modal, Some(Modal::Filter(text)) if text == "]"));
}

fn draw(app: &App, width: u16, height: u16, color: bool) -> Terminal<TestBackend> {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
    terminal
        .draw(|f| {
            ui::render(
                f,
                app,
                Theme {
                    color,
                    palette: ui::Palette::Terminal,
                    overrides: crate::theme_config::Overrides::default(),
                },
            );
        })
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

#[test]
fn clean_shows_general_categories_and_auto_selection_skips_personal_files() {
    use raccoon_core::Category;
    let mut fixture = fixture_with(&[
        ("Movies/holiday.mp4", 10 * 1024 * 1024),
        ("Downloads/setup.apk", 10 * 1024 * 1024),
    ]);
    fixture.app.session.config.delete.default = raccoon_core::config::RemoveMode::Delete;
    let screen = render(&fixture.app, 160, 48);
    assert!(screen.contains("videos"), "{screen}");
    assert!(screen.contains("installers"), "{screen}");
    assert!(screen.contains("moved to Trash"), "{screen}");
    fixture
        .app
        .on_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::NONE));
    let confirmation = render(&fixture.app, 160, 48);
    assert!(confirmation.contains("Move to Trash"), "{confirmation}");
    assert!(
        !confirmation.contains("Delete permanently"),
        "{confirmation}"
    );
    fixture
        .app
        .on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE));
    fixture
        .app
        .on_key(KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE));
    for row in &fixture.app.rows {
        if matches!(row.item.category, Category::Videos | Category::Installers) {
            assert!(!fixture.app.selected.contains(&row.item.id));
        }
    }
}

#[test]
fn clean_capture_and_download_filters_share_the_explore_parser() {
    let mut f = fixture_with(&[
        ("Desktop/Screenshot 2026.png", 1_200_000),
        ("Movies/Screen Recording 2026.mov", 1_200_000),
        ("Downloads/setup.zip", 1_200_000),
        ("Documents/report.zip", 1_200_000),
    ]);
    for (query, suffix) in [
        ("kind:screenshots", "Screenshot 2026.png"),
        ("kind:screen-recordings", "Screen Recording 2026.mov"),
        ("kind:old-downloads", "Downloads/setup.zip"),
    ] {
        f.app.modal = Some(Modal::Filter(query.to_owned()));
        key(&mut f.app, KeyCode::Enter);
        assert_eq!(f.app.visible().len(), 1, "{query}");
        assert!(
            f.app.current().unwrap().item.path.ends_with(suffix),
            "{query}"
        );
        let filter = crate::explore_view::Filter::parse(query.to_owned(), NOW)
            .unwrap()
            .in_home(&f.app.session.env.home);
        assert!(filter.matches_item(&f.app.current().unwrap().item));
    }
    f.app.modal = Some(Modal::Filter("kind:typo".to_owned()));
    key(&mut f.app, KeyCode::Enter);
    assert!(matches!(f.app.modal, Some(Modal::Notice { .. })));
    assert_eq!(f.app.filter, "kind:old-downloads");
}

#[test]
fn managed_categories_are_read_only_and_never_selected() {
    let mut f = fixture_with(&[(
        "Pictures/Photos.photoslibrary/originals/photo.jpg",
        1_200_000,
    )]);
    let screen = render(&f.app, 160, 48);
    assert!(screen.contains("photo libraries"), "{screen}");
    assert!(screen.contains("kept (read-only or protected)"), "{screen}");
    assert!(!screen.contains("would be moved to Trash"), "{screen}");
    key(&mut f.app, KeyCode::Char(' '));
    assert_eq!(f.app.selected.len(), 0);
    key(&mut f.app, KeyCode::Char('a'));
    assert!(
        f.app
            .rows
            .iter()
            .filter(|row| row.item.risk == raccoon_core::Risk::Protected)
            .all(|row| !f.app.selected.contains(&row.item.id))
    );
}

fn row_of(app: &App, rule: &str) -> usize {
    app.visible()
        .iter()
        .position(|&i| matches!(i, Line::Item(i) if app.rows[i].item.rule_id == rule))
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
fn clean_can_open_and_copy_the_absolute_path() {
    let mut f = fixture();
    let path = f.app.current().unwrap().item.path.clone();
    assert_eq!(key(&mut f.app, KeyCode::Char('i')), Effect::None);
    assert!(render(&f.app, 120, 24).contains("Full path"));
    assert_eq!(
        key(&mut f.app, KeyCode::Char('y')),
        Effect::CopyPath(path.clone())
    );
    key(&mut f.app, KeyCode::Esc);
    assert_eq!(key(&mut f.app, KeyCode::Char('y')), Effect::CopyPath(path));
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
fn long_and_wide_paths_wrap_in_details_and_shorten_in_lists() {
    let deep = format!(
        "workspace-prefix/{}/package.json",
        "very-long-directory-name/".repeat(8) + "ウェブアプリ🦝"
    );
    let modules = deep.replace("package.json", "node_modules/x.js");
    let mut f = fixture_with(&[(&deep, 10), (&modules, 400_000)]);
    for (width, height) in [(80, 24), (160, 48)] {
        let screen = render(&f.app, width, height);
        assert!(screen.contains("~/workspace-prefix/"), "{screen}");
        assert!(screen.contains("ウェブアプリ"), "{screen}");
        assert!(screen.contains("node_modules"), "{screen}");
        assert!(screen.contains("Action:"), "{screen}");
        assert!(screen.contains("would be deleted permanently"), "{screen}");
    }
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
    explore_done(&mut f.app, &home, explore(&home));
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
    explore_done(&mut f.app, &code, explore(&code));
    snapshot("explore", &f.app);
}

fn explore_done(
    app: &mut App,
    path: &Path,
    result: std::io::Result<Vec<raccoon_core::explore::Entry>>,
) {
    if let Some(request) = app
        .explore
        .request
        .clone()
        .filter(|request| request.path == path)
    {
        app.explore.complete(
            &request,
            result.map(|entries| {
                let mut listing = raccoon_core::explore::Listing::default();
                listing.entries = entries.into();
                listing
            }),
            std::time::Instant::now(),
        );
    }
}

/// Like the app's measurement, with file-system independent sizes.
fn explore(dir: &Path) -> std::io::Result<Vec<raccoon_core::explore::Entry>> {
    let mut entries = raccoon_core::explore::children(
        dir,
        &raccoon_core::size::Progress::default(),
        &std::sync::atomic::AtomicBool::new(false),
    )?;
    for e in &mut entries {
        e.bytes = apparent_size(&e.path);
    }
    Ok(entries)
}

/// Queues the venv for approval through the agent path.
fn queue_for_approval(app: &mut App) {
    let session = &app.session;
    let mut items = scan::scan(&session.env, &session.catalog, &ScanOptions::default()).items;
    for item in &mut items {
        item.bytes = apparent_size(&item.path);
    }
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
    // Rendering uses a fixed journal total: actual allocation includes directory
    // blocks and differs between APFS and ext4. Core tests cover accounting.
    for op in &mut f.app.history.ops {
        op.freed_bytes = if op.actor.is_human() {
            196 * 1024
        } else {
            396 * 1024
        };
    }
    // Operation ids depend on the process id; mask them for the snapshot.
    let mut screen = render(&f.app, 160, 48);
    for op in &f.app.history.ops {
        screen = screen.replace(&op.op_id, &"#".repeat(op.op_id.len()));
    }
    insta::assert_snapshot!("history_160x48", screen);
}

#[test]
fn history_narrow_layout_and_restore_hint_follow_the_selection() {
    use raccoon_core::journal::{Entry, Outcome};
    use raccoon_core::rules::Risk;

    let f = fixture();
    let env = f.app.session.env.clone();
    let journal = f.app.session.journal();
    let record = |op: &str, item: &str, outcome| {
        journal
            .append(&Entry {
                op_id: op.to_owned(),
                at: NOW,
                actor: Actor::agent("cleanup-assistant"),
                item_id: item.to_owned(),
                path: env.home.join("code").join(item),
                rule_id: "node-modules".to_owned(),
                risk: Risk::Regenerable,
                bytes: 256 * 1024,
                outcome,
            })
            .unwrap();
    };
    let trashed = || Outcome::Trashed {
        trash_path: Some(env.private_trash_dir().join("payload")),
    };
    let deleted = "000000000001";
    let restored = "000000000002";
    let available = "0123456789abcdef1234";
    record(deleted, "build-cache", Outcome::Deleted);
    record(restored, "original-cache", trashed());
    record(
        "restore-000000000002",
        "original-cache",
        Outcome::Restored {
            from_op: restored.to_owned(),
        },
    );
    record(available, "unused-build", Outcome::Deleted);
    record(available, "node_modules", trashed());

    let mut app = App::new(Session::load(env).unwrap(), NOW);
    keys(&mut app, "4");
    let screen = render(&app, 80, 24);
    assert!(screen.contains("2027-01-15T08:00:00Z"));
    assert!(screen.contains("0123456789a…"));
    assert!(screen.contains(deleted));
    assert!(screen.contains(restored));
    assert!(screen.contains("restore-000…"));
    assert!(screen.contains("deleted 1, trashed 1"));
    assert!(screen.contains("Restore ⟨u⟩"));
    insta::assert_snapshot!("history_80x24", screen);

    for _ in 0..3 {
        key(&mut app, KeyCode::Char('j'));
        assert!(!render(&app, 80, 24).contains("Restore ⟨u⟩"));
    }
    key(&mut app, KeyCode::Char('g'));
    assert!(render(&app, 80, 24).contains("Restore ⟨u⟩"));
    key(&mut app, KeyCode::Char('u'));
    assert!(matches!(
        app.modal.as_ref(),
        Some(Modal::Confirm(confirm))
            if matches!(&confirm.on_yes, crate::app::OnYes::Run(crate::app::Op::Restore(id)) if id == available)
    ));
    key(&mut app, KeyCode::Esc);
    keys(&mut app, "dY");
    assert_eq!(journal.read().unwrap().entries.len(), 5);
    keys(&mut app, "dy");
    assert_eq!(journal.read().unwrap().entries.len(), 3);
    key(&mut app, KeyCode::Esc);
    keys(&mut app, "/missing");
    key(&mut app, KeyCode::Enter);
    assert_eq!(app.history.visible(), [] as [usize; 0]);
    keys(&mut app, "Dy");
    assert_eq!(journal.read().unwrap().entries, []);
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
    let item_row = find_row(buffer, "293.0 KiB regenerable");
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
fn selected_row_keeps_policy_colors() {
    let f = fixture();
    let terminal = draw(&f.app, 160, 48, true);
    let buffer = terminal.backend().buffer();
    let y = find_row(buffer, "293.0 KiB regenerable");
    let row = row_text(buffer, y);
    assert!(row.contains('›'));
    let size = u16::try_from(row[..row.rfind("293.0 KiB").unwrap()].chars().count()).unwrap();
    assert_eq!(buffer[(size, y)].fg, ratatui::style::Color::White);
    for label in ["regenerable", "auto"] {
        let x = u16::try_from(row[..row.find(label).unwrap()].chars().count()).unwrap();
        assert_eq!(buffer[(x, y)].fg, ratatui::style::Color::Green);
        assert_eq!(buffer[(x, y)].bg, ratatui::style::Color::Indexed(237));
    }
}

#[test]
fn shortcut_footer_fits_and_tracks_focus() {
    let mut f = fixture();
    let narrow = draw(&f.app, 80, 24, false);
    let wide = draw(&f.app, 160, 48, false);
    let narrow_keys = row_text(narrow.backend().buffer(), 23);
    let wide_keys = row_text(wide.backend().buffer(), 47);
    assert!(narrow_keys.contains("Help ⟨?⟩"));
    assert!(wide_keys.contains("Sort ⟨o⟩"));
    for pair in narrow_keys.trim().split(" │ ") {
        assert!(pair.ends_with('⟩') && wide_keys.contains(pair), "{pair}");
    }
    key(&mut f.app, KeyCode::Tab);
    let categories = draw(&f.app, 80, 24, false);
    assert!(row_text(categories.backend().buffer(), 23).contains("Items ⟨Tab⟩"));
}

#[test]
fn shortcut_footer_hides_unavailable_actions() {
    let mut f = fixture();
    for row in &mut f.app.rows {
        row.action = raccoon_core::config::Action::Never;
    }
    let screen = draw(&f.app, 160, 48, false);
    let keys = row_text(screen.backend().buffer(), 47);
    for hint in ["Select ⟨Space⟩", "Remove ⟨d⟩", "Ask AI ⟨s⟩"] {
        assert!(!keys.contains(hint), "{keys}");
    }

    let mut f = fixture();
    f.app.scanning = true;
    let screen = draw(&f.app, 160, 48, false);
    let keys = row_text(screen.backend().buffer(), 47);
    assert!(keys.contains("Cancel scan ⟨Esc⟩"));
    assert!(!keys.contains("Ask AI ⟨s⟩"));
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
fn terminal_confirmation_drains_input_and_enforces_the_grace_period() {
    use ratatui::crossterm::event::{Event, KeyEventKind};
    use std::time::{Duration, Instant};

    let mut f = fixture();
    f.app.cursor = row_of(&f.app, "node-modules");
    let target = f.app.session.env.home.join("code/web/node_modules");
    let start = Instant::now();
    let clock = std::cell::Cell::new(start);
    let mut input = ScriptedInput::new(&clock);
    let mut opened = None;
    let press = |ch| Event::Key(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE));
    let mut step = |app: &mut App, input: &mut ScriptedInput<'_>| {
        crate::next_effect(app, input, &mut opened, || clock.get(), || NOW).unwrap()
    };
    input.events.extend([press('d'), press('y')]);
    assert!(target.is_dir());
    assert_eq!(step(&mut f.app, &mut input), Effect::None);
    assert!(input.events.is_empty());
    assert!(matches!(f.app.modal, Some(Modal::Confirm(_))));
    clock.set(start + crate::CONFIRM_GRACE);
    input.events.push_back(press('y'));
    assert_eq!(step(&mut f.app, &mut input), Effect::None);
    assert!(matches!(f.app.modal, Some(Modal::Confirm(_))));
    assert!(exists(&f.app, "code/web/node_modules"));

    clock.set(start + crate::CONFIRM_GRACE + Duration::from_millis(1));
    for event in [
        Event::Paste("y".to_owned()),
        Event::Key(KeyEvent::new_with_kind(
            KeyCode::Char('y'),
            KeyModifiers::NONE,
            KeyEventKind::Repeat,
        )),
        Event::Key(KeyEvent::new_with_kind(
            KeyCode::Char('y'),
            KeyModifiers::NONE,
            KeyEventKind::Release,
        )),
    ] {
        input.events.push_back(event);
        assert_eq!(step(&mut f.app, &mut input), Effect::None);
        assert!(matches!(f.app.modal, Some(Modal::Confirm(_))));
    }
    input.events.push_back(press('y'));
    let Effect::Run(op @ crate::app::Op::Remove(_)) = step(&mut f.app, &mut input) else {
        panic!("expected a removal effect at the grace boundary");
    };
    input.events.extend([press('d'), press('y')]);
    input.removed_before_drain = Some(target);
    assert_eq!(
        crate::run_and_drain(&mut f.app, op, &mut input).unwrap(),
        Effect::None
    );
    assert!(input.removed_before_drain.is_none());
    assert!(
        input.events.is_empty(),
        "busy input drained before the next dispatch"
    );
    assert_eq!(step(&mut f.app, &mut input), Effect::None);
    assert!(matches!(f.app.modal, Some(Modal::Notice { .. })));
}

struct ScriptedInput<'a> {
    events: std::collections::VecDeque<ratatui::crossterm::event::Event>,
    clock: &'a std::cell::Cell<std::time::Instant>,
    poll_error: bool,
    read_error: bool,
    removed_before_drain: Option<std::path::PathBuf>,
}

impl<'a> ScriptedInput<'a> {
    fn new(clock: &'a std::cell::Cell<std::time::Instant>) -> Self {
        Self {
            events: std::collections::VecDeque::new(),
            clock,
            poll_error: false,
            read_error: false,
            removed_before_drain: None,
        }
    }
}

impl crate::Input for ScriptedInput<'_> {
    fn poll(&mut self, timeout: std::time::Duration) -> std::io::Result<bool> {
        if self.poll_error {
            return Err(std::io::Error::other("poll failed"));
        }
        if timeout.is_zero() {
            if let Some(path) = self.removed_before_drain.take() {
                assert!(!path.exists(), "the operation must run before its drain");
            }
            if !self.events.is_empty() {
                self.clock
                    .set(self.clock.get() + std::time::Duration::from_millis(1));
            }
        }
        Ok(!self.events.is_empty())
    }

    fn read(&mut self) -> std::io::Result<ratatui::crossterm::event::Event> {
        if self.read_error {
            return Err(std::io::Error::other("read failed"));
        }
        Ok(self.events.pop_front().expect("polled an event"))
    }
}

#[test]
fn restore_confirmation_restarts_grace_after_cancellation() {
    use ratatui::crossterm::event::Event;
    let mut f = fixture();
    f.app.cursor = row_of(&f.app, "python-venv");
    keys(&mut f.app, " dy");
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "4");

    let start = std::time::Instant::now();
    let clock = std::cell::Cell::new(start);
    let mut input = ScriptedInput::new(&clock);
    let mut opened = None;
    let mut send = |code, modifiers| {
        input
            .events
            .push_back(Event::Key(KeyEvent::new(code, modifiers)));
        crate::next_effect(&mut f.app, &mut input, &mut opened, || clock.get(), || NOW).unwrap()
    };
    for (round, cancel) in [
        (0, (KeyCode::Char('y'), KeyModifiers::CONTROL)),
        (1, (KeyCode::Char('Y'), KeyModifiers::SHIFT)),
        (2, (KeyCode::Esc, KeyModifiers::NONE)),
    ] {
        clock.set(start + crate::CONFIRM_GRACE * round);
        assert_eq!(send(KeyCode::Char('u'), KeyModifiers::NONE), Effect::None);
        assert_eq!(send(KeyCode::Char('y'), KeyModifiers::NONE), Effect::None);
        clock.set(clock.get() + crate::CONFIRM_GRACE);
        assert_eq!(send(cancel.0, cancel.1), Effect::None);
    }
    assert_eq!(send(KeyCode::Char('u'), KeyModifiers::NONE), Effect::None);
    assert_eq!(send(KeyCode::Char('y'), KeyModifiers::NONE), Effect::None);
    clock.set(clock.get() + crate::CONFIRM_GRACE);
    assert!(matches!(
        send(KeyCode::Char('y'), KeyModifiers::NONE),
        Effect::Run(crate::app::Op::Restore(_))
    ));
    assert!(!exists(&f.app, "code/api/.venv"));
    assert!(opened.is_none());
}

#[test]
fn confirmation_drain_propagates_terminal_errors() {
    let clock = std::cell::Cell::new(std::time::Instant::now());
    let mut input = ScriptedInput::new(&clock);
    input.poll_error = true;
    assert_eq!(
        crate::drain_input(&mut input).unwrap_err().to_string(),
        "poll failed"
    );
    input.poll_error = false;
    input.read_error = true;
    input
        .events
        .push_back(ratatui::crossterm::event::Event::FocusGained);
    assert_eq!(
        crate::drain_input(&mut input).unwrap_err().to_string(),
        "read failed"
    );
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
    let first = &f.app.rows[item_at(&f.app, 0)];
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
    explore_done(&mut f.app, &home, explore(&home));
    f.app.explore.cursor = f
        .app
        .explore
        .entries
        .iter()
        .position(|e| e.path == code)
        .unwrap();
    key(&mut f.app, KeyCode::Enter);
    // A late result for the previous directory is ignored.
    explore_done(&mut f.app, &home, Ok(Vec::new()));
    assert!(f.app.explore.loading());
    explore_done(&mut f.app, &code, explore(&code));
    assert_eq!(key(&mut f.app, KeyCode::Backspace), Effect::None);
    assert!(!f.app.explore.loading());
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

// ------------------------------------------------------------------ AI ----

use std::sync::atomic::AtomicBool;

use raccoon_ai::{Advisor, AiError, Availability};
use raccoon_core::config::AiConfig;

/// Calls everything it is shown "clean" with full confidence: the worst
/// advice possible, used to prove advice changes nothing.
struct CleanEverything {
    remote: bool,
}

impl Advisor for CleanEverything {
    fn name(&self) -> &'static str {
        if self.remote { "cloudy" } else { "local" }
    }
    fn provider(&self) -> &'static str {
        "Cloudy Corp"
    }
    fn remote(&self) -> bool {
        self.remote
    }
    fn max_items(&self) -> usize {
        100
    }
    fn availability(&self) -> Availability {
        Availability::Available
    }
    fn ask(
        &self,
        _instructions: &str,
        items: &str,
        _cancel: &AtomicBool,
    ) -> Result<String, AiError> {
        let rows: Vec<serde_json::Value> = serde_json::from_str(items).unwrap();
        let suggestions: Vec<serde_json::Value> = rows
            .iter()
            .map(|r| serde_json::json!({"id": r["id"], "verdict": "clean", "confidence": 1.0, "reason": "delete it all"}))
            .collect();
        Ok(serde_json::json!({ "suggestions": suggestions }).to_string())
    }
}

#[allow(clippy::unnecessary_wraps)]
fn local_advisor(_: &AiConfig) -> Result<Box<dyn Advisor>, AiError> {
    Ok(Box::new(CleanEverything { remote: false }))
}

#[allow(clippy::unnecessary_wraps)]
fn remote_advisor(_: &AiConfig) -> Result<Box<dyn Advisor>, AiError> {
    Ok(Box::new(CleanEverything { remote: true }))
}

fn no_advisor(_: &AiConfig) -> Result<Box<dyn Advisor>, AiError> {
    Err(AiError::NoBackend(Some(
        "Apple Intelligence is turned off".to_owned(),
    )))
}

/// Runs an AI request the way the event loop does, synchronously.
fn ask_ai(app: &mut App) {
    let job = app.start_ai().expect("a job");
    assert!(app.asking.is_some());
    let result = job.run(&AtomicBool::new(false));
    app.on_ai_done(result);
}

#[test]
fn ask_ai_without_a_backend_explains_why() {
    let mut f = fixture();
    f.app.advisor_factory = no_advisor;
    assert_eq!(key(&mut f.app, KeyCode::Char('s')), Effect::None);
    let Some(Modal::Notice { lines, .. }) = &f.app.modal else {
        panic!("expected a notice, got {:?}", f.app.modal);
    };
    // Notices wrap; join the lines to check the whole message.
    let text = lines
        .iter()
        .map(|l| match l {
            crate::app::DialogLine::Text(t) => t.as_str(),
            _ => "",
        })
        .collect::<Vec<_>>()
        .join(" ");
    assert!(
        text.contains("Apple Intelligence is turned off") && text.contains("ai.backend"),
        "{text}"
    );
}

#[test]
fn local_models_run_without_a_dialog_and_never_change_what_is_removed() {
    let mut f = fixture();
    f.app.advisor_factory = local_advisor;
    keys(&mut f.app, "a");
    let selected_before = f.app.selected.clone();
    keys(&mut f.app, "d");
    let Some(Modal::Confirm(before)) = f.app.modal.clone() else {
        panic!("no confirm")
    };
    key(&mut f.app, KeyCode::Esc);

    assert_eq!(key(&mut f.app, KeyCode::Char('s')), Effect::AskAi);
    ask_ai(&mut f.app);
    assert!(f.app.asking.is_none());
    assert_eq!(f.app.suggestions.len(), 3, "every item was called clean");
    assert!(
        f.app.status.contains("local answered for 3 of 3 items"),
        "{}",
        f.app.status
    );

    // Selecting auto items and the removal dialog are exactly as before.
    keys(&mut f.app, "Aa");
    assert_eq!(
        f.app.selected, selected_before,
        "the ask item is not selected"
    );
    keys(&mut f.app, "d");
    let Some(Modal::Confirm(after)) = f.app.modal.clone() else {
        panic!("no confirm")
    };
    assert_eq!(before.title, after.title);
    assert_eq!(before.lines, after.lines);
    let venv = &f.app.rows[item_at(&f.app, row_of(&f.app, "python-venv"))];
    assert_eq!(venv.action, raccoon_core::config::Action::Ask);
}

#[test]
fn remote_models_ask_for_consent_naming_the_provider() {
    let mut f = fixture();
    f.app.advisor_factory = remote_advisor;
    assert_eq!(key(&mut f.app, KeyCode::Char('s')), Effect::None);
    let Some(Modal::Confirm(confirm)) = f.app.modal.clone() else {
        panic!("expected a confirmation, got {:?}", f.app.modal);
    };
    assert!(!confirm.destructive());
    assert!(
        confirm.title.starts_with("Ask cloudy about 3 items"),
        "{}",
        confirm.title
    );
    assert!(format!("{:?}", confirm.lines).contains("Sends to: Cloudy Corp (cloudy)"));
    let screen = render(&f.app, 80, 24);
    assert!(
        screen.contains("Sends to: Cloudy Corp (cloudy)"),
        "{screen}"
    );
    assert_eq!(key(&mut f.app, KeyCode::Char('n')), Effect::None);
    assert!(f.app.suggestions.is_empty(), "nothing was asked");
    keys(&mut f.app, "s");
    assert_eq!(key(&mut f.app, KeyCode::Char('y')), Effect::AskAi);
}

#[test]
fn esc_cancels_a_running_request() {
    let mut f = fixture();
    f.app.advisor_factory = local_advisor;
    let _job = f.app.start_ai().unwrap();
    assert!(render(&f.app, 80, 24).contains("Asking local about 3 items"));
    assert_eq!(key(&mut f.app, KeyCode::Esc), Effect::CancelAi);
    f.app.on_ai_cancelled();
    assert!(f.app.asking.is_none());
    assert!(f.app.suggestions.is_empty());
}

#[test]
fn rescan_clears_rendered_advice_for_surviving_items() {
    let mut f = fixture();
    f.app.advisor_factory = local_advisor;
    ask_ai(&mut f.app);
    let id = f.app.rows[0].item.id.clone();
    f.app.unanswered.insert(id.clone());
    f.app.ai_experimental = true;
    assert!(render(&f.app, 160, 48).contains("delete it all"));
    assert!(render(&f.app, 160, 48).contains("local answered for"));

    rescan(&mut f.app);

    assert!(f.app.rows.iter().any(|row| row.item.id == id));
    assert!(f.app.suggestions.is_empty());
    assert!(f.app.unanswered.is_empty());
    assert!(f.app.advised_by.is_none());
    assert!(!f.app.ai_experimental);
    assert!(!render(&f.app, 160, 48).contains("delete it all"));
    assert!(!render(&f.app, 160, 48).contains("local answered for"));
    assert_eq!(key(&mut f.app, KeyCode::Char('s')), Effect::AskAi);
    ask_ai(&mut f.app);
    assert!(f.app.suggestions.contains_key(&id));
    f.app.set_status("Unrelated status");
    rescan(&mut f.app);
    assert_eq!(f.app.status, "Unrelated status");
}

#[test]
fn starting_a_scan_disconnects_the_previous_ai_result() {
    let mut f = fixture();
    f.app.advisor_factory = local_advisor;
    let old_job = f.app.start_ai().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let cancel = std::sync::Arc::new(AtomicBool::new(false));
    let mut jobs = crate::Jobs {
        ai: Some(crate::AiRun {
            rx,
            cancel: cancel.clone(),
        }),
        ..crate::Jobs::default()
    };
    crate::start_scan(&mut f.app, &mut jobs, &crate::Options::default());
    assert!(cancel.load(std::sync::atomic::Ordering::Relaxed));
    assert!(f.app.asking.is_none());
    assert!(tx.send(old_job.run(&AtomicBool::new(false))).is_err());
    assert_eq!(key(&mut f.app, KeyCode::Char('s')), Effect::None);
    jobs.cancel_all();
}

#[test]
fn ai_column_fits_80_columns_as_letters() {
    let mut f = fixture();
    f.app.advisor_factory = local_advisor;
    ask_ai(&mut f.app);
    f.app.cursor = row_of(&f.app, "python-venv");
    insta::assert_snapshot!("ai_80x24", render(&f.app, 80, 24));
    let screen = render(&f.app, 80, 24);
    assert!(
        screen.contains("redownloadable"),
        "risk is not truncated:\n{screen}"
    );
    assert!(
        screen.contains("~/code/api/.venv"),
        "paths stay readable:\n{screen}"
    );
    insta::assert_snapshot!("ai_160x48", render(&f.app, 160, 48));
}

#[test]
fn experimental_advice_is_labelled() {
    let mut f = fixture();
    f.app.advised_by = Some("apple-fm");
    f.app.ai_experimental = true;
    let venv = f.app.rows[item_at(&f.app, row_of(&f.app, "python-venv"))]
        .item
        .id
        .clone();
    f.app.suggestions.insert(
        venv.clone(),
        raccoon_ai::Suggestion {
            item_id: venv,
            verdict: raccoon_ai::Verdict::Review,
            confidence: None,
            reason: "old environment".to_owned(),
        },
    );
    f.app.cursor = row_of(&f.app, "python-venv");
    let screen = render(&f.app, 160, 48);
    assert!(screen.contains("AI: apple-fm, experimental"), "{screen}");
    assert!(
        screen.contains("AI (apple-fm, experimental): review · old"),
        "{screen}"
    );
    assert!(!screen.contains('%'), "no confidence shown:\n{screen}");
}

#[test]
fn help_fits_80x24_with_the_legend() {
    let mut f = fixture();
    keys(&mut f.app, "?");
    let screen = render(&f.app, 80, 24);
    assert!(!screen.contains("more lines"), "help is cut off:\n{screen}");
    for needle in [
        "regen/redown/review",
        "c/k/r",
        "≈ sizes are estimates",
        "/ to search, esc to close",
    ] {
        assert!(screen.contains(needle), "{needle} missing:\n{screen}");
    }
}

#[test]
fn deciding_policy_step_stays_visible_in_short_details() {
    let project = "long-project-directory-".repeat(5);
    let marker = format!("code/{project}/package.json");
    let data = format!("code/{project}/node_modules/large");
    let mut f = fixture_with(&[(&marker, 4), (&data, 400_000)]);
    f.app
        .session
        .config
        .policy
        .paths
        .push(raccoon_core::config::PathOverride {
            glob: "~/code/**".to_owned(),
            action: raccoon_core::config::Action::Ask,
        });
    rescan(&mut f.app);
    f.app.advised_by = Some("local");
    let id = f.app.current().unwrap().item.id.clone();
    f.app.suggestions.insert(
        id.clone(),
        raccoon_ai::Suggestion {
            item_id: id,
            verdict: raccoon_ai::Verdict::Keep,
            confidence: None,
            reason: "Keep it".to_owned(),
        },
    );
    for width in [80, 120, 160] {
        let screen = render(&f.app, width, if width == 160 { 48 } else { 24 });
        assert!(screen.contains("Action: ask · path override"), "{screen}");
        assert!(
            screen.contains("policy.paths \"~/code/**\" = ask"),
            "{screen}"
        );
        assert!(screen.contains("Risk: regenerable"), "{screen}");
        assert!(screen.contains("Keep it"), "{screen}");
        assert!(screen.contains("…"), "{screen}");
    }

    write(
        &f.app.session.env.home,
        &format!("code/{project}/node_modules/vendor/.git/HEAD"),
        10,
    );
    rescan(&mut f.app);
    for width in [80, 120, 160] {
        let screen = render(&f.app, width, if width == 160 { 48 } else { 24 });
        assert!(screen.contains("Action: never · contents"), "{screen}");
        assert!(screen.contains("contains a git repository"), "{screen}");
        if width == 160 {
            let trace = screen.split_once("Why:").unwrap().1;
            assert!(
                trace.find("path_override → ask").unwrap()
                    < trace.find("contents → never").unwrap()
            );
        }
    }
}

#[test]
fn details_do_not_attribute_a_cached_action_to_a_newer_trace() {
    let mut f = fixture();
    f.app.session.config.policy.recent_window = std::time::Duration::from_secs(10);
    f.app
        .session
        .config
        .policy
        .paths
        .push(raccoon_core::config::PathOverride {
            glob: "~/code/**".to_owned(),
            action: raccoon_core::config::Action::Auto,
        });
    let modified = f.app.current().unwrap().item.newest_mtime;
    f.app.now = modified + 1;
    rescan(&mut f.app);
    assert!(
        render(&f.app, 80, 24).contains("Action: ask · recently modified"),
        "the selected regenerable item should initially be recent"
    );
    let reason = f.app.current().unwrap().reason.clone();

    f.app.now = modified + 20;
    keys(&mut f.app, "jk");
    assert_eq!(
        f.app.current_decision().unwrap().action,
        raccoon_core::config::Action::Auto
    );
    let screen = render(&f.app, 80, 24);
    assert!(
        screen.contains(&format!("Action: ask · {reason}")),
        "{screen}"
    );
    let wide = render(&f.app, 160, 48);
    assert!(!wide.contains("Why:"), "{wide}");
}

#[test]
fn long_reasons_wrap_in_the_wide_layout() {
    let mut f = fixture();
    let venv = f.app.rows[item_at(&f.app, row_of(&f.app, "python-venv"))]
        .item
        .id
        .clone();
    f.app.advised_by = Some("claude");
    f.app.suggestions.insert(
        venv.clone(),
        raccoon_ai::Suggestion {
            item_id: venv,
            verdict: raccoon_ai::Verdict::Keep,
            confidence: Some(0.7),
            reason: "Python venv is redownloadable and untracked, but the project was modified today and rebuilding it is costly.".to_owned(),
        },
    );
    f.app.cursor = row_of(&f.app, "python-venv");
    let wide = render(&f.app, 200, 60);
    assert!(
        wide.contains("rebuilding it is costly."),
        "reason cut in the wide layout:\n{wide}"
    );
    assert!(wide.contains("advice only"), "{wide}");
    let narrow = render(&f.app, 80, 24);
    assert!(
        !narrow.contains("costly"),
        "narrow keeps one line so the facts stay visible"
    );
    assert!(narrow.contains("Risk: redownloadable"), "{narrow}");
}

#[test]
fn error_notices_wrap_instead_of_cutting_hints() {
    let mut f = fixture();
    f.app.advisor_factory = no_advisor;
    keys(&mut f.app, "s");
    let screen = render(&f.app, 80, 24);
    assert!(screen.contains("Apple Intelligence is"), "{screen}");
    assert!(
        screen.contains("raccoon's config"),
        "the end of the message is visible:\n{screen}"
    );
}

/// The base fixture plus three `__pycache__` folders in the Python project.
/// Each is smaller than `node_modules` (300 kB) but together they are
/// larger, so sorting by size puts the group first.
fn grouped() -> Fixture {
    fixture_with(&[
        ("code/api/a/__pycache__/m.pyc", 150_000),
        ("code/api/b/__pycache__/m.pyc", 120_000),
        ("code/api/c/__pycache__/m.pyc", 100_000),
    ])
}

fn group_line(app: &App) -> usize {
    app.visible()
        .iter()
        .position(|l| matches!(l, Line::Group(_)))
        .expect("a group line")
}

#[test]
fn pycache_folders_show_as_one_collapsed_group() {
    let mut f = grouped();
    assert_eq!(f.app.visible().len(), 4, "3 items and 1 group line");
    assert_eq!(group_line(&f.app), 0, "sorted by the group's total size");
    assert_eq!(f.app.visible_items().count(), 6);
    f.app.cursor = group_line(&f.app);
    assert_eq!(f.app.current_group().unwrap().members.len(), 3);
    assert!(f.app.current().is_none());
    snapshot("group_collapsed", &f.app);

    key(&mut f.app, KeyCode::Enter);
    assert_eq!(f.app.visible().len(), 7);
    assert!(matches!(f.app.visible()[f.app.cursor], Line::Group(_)));
    key(&mut f.app, KeyCode::Down);
    let first = f.app.current().unwrap();
    assert!(
        first.item.path.ends_with("a/__pycache__"),
        "largest member first"
    );
    snapshot("group_expanded", &f.app);

    // Enter on a member closes its group and returns to the group line.
    key(&mut f.app, KeyCode::Down);
    key(&mut f.app, KeyCode::Enter);
    assert_eq!(f.app.visible().len(), 4);
    assert_eq!(f.app.cursor, group_line(&f.app));

    // Enter does nothing while the categories pane has focus.
    key(&mut f.app, KeyCode::Tab);
    key(&mut f.app, KeyCode::Enter);
    assert_eq!(f.app.visible().len(), 4);
}

#[test]
fn a_group_left_with_one_item_shows_as_that_item() {
    let mut f = grouped();
    f.app.cursor = group_line(&f.app);
    key(&mut f.app, KeyCode::Enter);
    // Select the two largest members and remove only them.
    for _ in 0..2 {
        key(&mut f.app, KeyCode::Down);
        key(&mut f.app, KeyCode::Char(' '));
    }
    key(&mut f.app, KeyCode::Char('d'));
    key(&mut f.app, KeyCode::Char('y'));
    assert!(exists(&f.app, "code/api/c/__pycache__"));
    assert!(
        !f.app
            .visible()
            .iter()
            .any(|l| matches!(l, Line::Group(_) | Line::Member(..)))
    );
    assert!(
        f.app
            .rows
            .iter()
            .any(|r| r.item.path.ends_with("c/__pycache__"))
    );
}

#[test]
fn space_selects_a_whole_group_and_marks_partial_selection() {
    let mut f = grouped();
    f.app.cursor = group_line(&f.app);
    let ids = f.app.selectable(f.app.current_group().unwrap());
    assert_eq!(ids.len(), 3);
    key(&mut f.app, KeyCode::Char(' '));
    assert!(ids.iter().all(|id| f.app.selected.contains(id)));
    key(&mut f.app, KeyCode::Char(' '));
    assert!(f.app.selected.is_empty());

    // One member chosen by hand: the group shows [~].
    key(&mut f.app, KeyCode::Enter);
    key(&mut f.app, KeyCode::Down);
    key(&mut f.app, KeyCode::Char(' '));
    let screen = render(&f.app, 80, 24);
    assert!(screen.contains("[~]"), "{screen}");
    // Space on a partly chosen group selects the rest.
    key(&mut f.app, KeyCode::Up);
    key(&mut f.app, KeyCode::Char(' '));
    assert!(ids.iter().all(|id| f.app.selected.contains(id)));
}

#[test]
fn auto_selection_and_filter_include_group_members() {
    let mut f = grouped();
    key(&mut f.app, KeyCode::Char('a'));
    let pycache: Vec<_> = f
        .app
        .rows
        .iter()
        .filter(|r| r.item.rule_id == "pycache")
        .collect();
    assert!(pycache.iter().all(|r| f.app.selected.contains(&r.item.id)));

    // A filter that matches one member keeps the whole group.
    f.app.filter = "api/b/".to_owned();
    key(&mut f.app, KeyCode::Char('o'));
    key(&mut f.app, KeyCode::Char('o'));
    key(&mut f.app, KeyCode::Char('o'));
    assert_eq!(f.app.visible().len(), 1);
    assert_eq!(f.app.visible_items().count(), 3);
}

#[test]
fn removing_a_group_removes_only_its_members() {
    let mut f = grouped();
    f.app.cursor = group_line(&f.app);
    key(&mut f.app, KeyCode::Char('d'));
    let Some(Modal::Confirm(confirm)) = &f.app.modal else {
        panic!("expected a confirmation, got {:?}", f.app.modal);
    };
    assert_eq!(confirm.title, "Remove 3 items?");
    key(&mut f.app, KeyCode::Char('y'));
    for name in ["a", "b", "c"] {
        assert!(
            !exists(&f.app, &format!("code/api/{name}/__pycache__")),
            "{name}"
        );
    }
    assert!(exists(&f.app, "code/api/.venv"));
    assert!(exists(&f.app, "code/web/node_modules"));
    let op = &f.app.history.ops[0];
    assert_eq!(op.entries.len(), 3, "one journal entry per member");
}

/// A remote advisor whose quick check passes and whose full check (slow
/// for codex, which starts a process) says no.
struct SlowCheck;

impl Advisor for SlowCheck {
    fn name(&self) -> &'static str {
        "slow"
    }
    fn provider(&self) -> &'static str {
        "Slow Corp"
    }
    fn remote(&self) -> bool {
        true
    }
    fn max_items(&self) -> usize {
        100
    }
    fn availability(&self) -> Availability {
        Availability::Unavailable("command execution stays on".to_owned())
    }
    fn quick_availability(&self) -> Availability {
        Availability::Available
    }
    fn ask(&self, _: &str, _: &str, _: &AtomicBool) -> Result<String, AiError> {
        unreachable!("suggest checks availability first")
    }
}

#[allow(clippy::unnecessary_wraps)]
fn slow_advisor(_: &AiConfig) -> Result<Box<dyn Advisor>, AiError> {
    Ok(Box::new(SlowCheck))
}

#[test]
fn the_slow_ai_check_runs_on_the_worker_not_on_key_press() {
    let mut f = fixture();
    f.app.advisor_factory = slow_advisor;
    // `s` only runs the quick check: had it run the full one, this would
    // be the "not available" notice instead of the consent dialog.
    key(&mut f.app, KeyCode::Char('s'));
    assert!(matches!(f.app.modal, Some(Modal::Confirm(_))));
    assert_eq!(key(&mut f.app, KeyCode::Char('y')), Effect::AskAi);
    // The worker's refusal comes back as a notice.
    ask_ai(&mut f.app);
    let Some(Modal::Notice { title, lines }) = &f.app.modal else {
        panic!("expected a notice, got {:?}", f.app.modal);
    };
    assert!(title.contains("slow"), "{title}");
    assert!(format!("{lines:?}").contains("command execution stays on"));
}

#[test]
fn explore_adopts_a_running_preload_and_cancels_it_on_back() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    use crate::explore_view::Mode;

    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    let code = home.join("code");
    key(&mut f.app, KeyCode::Char('2'));
    let request = f.app.explore.request.clone().unwrap();
    let listing = raccoon_core::explore::listing(&home, None, &AtomicBool::new(false), None);
    let now = Instant::now();
    f.app.explore.complete(&request, listing, now);
    let preload = f.app.explore.next_preload(now).unwrap();
    assert_eq!(preload.path, code);
    let (tx, rx) = std::sync::mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let mut active = Some(crate::ExploreJob {
        request: preload,
        rx,
        cancel: Arc::clone(&cancel),
        speculative: Arc::new(AtomicBool::new(true)),
        started_speculative: true,
    });

    f.app.explore.open(code);
    crate::poll_explore(&mut f.app, &mut active, now);
    let job = active.as_ref().unwrap();
    assert_eq!(job.request.mode, Mode::Measure);
    assert!(!job.speculative.load(Ordering::Relaxed));
    assert!(!cancel.load(Ordering::Relaxed));

    key(&mut f.app, KeyCode::Backspace);
    assert_eq!(f.app.explore.path, home);
    assert!(!f.app.explore.loading());
    crate::poll_explore(&mut f.app, &mut active, now);
    assert!(cancel.load(Ordering::Relaxed));
    tx.send(Ok(raccoon_core::explore::Listing::default()))
        .unwrap();
    crate::poll_explore(&mut f.app, &mut active, now);
    assert!(active.is_none());
    assert!(!f.app.explore.entries.is_empty());
}

#[test]
fn explore_refresh_status_and_old_rows_remain_visible_during_a_scan() {
    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    key(&mut f.app, KeyCode::Char('2'));
    explore_done(&mut f.app, &home, explore(&home));
    f.app.scanning = true;
    key(&mut f.app, KeyCode::Char('r'));
    let refreshing = render(&f.app, 80, 24);
    assert!(refreshing.contains("Refreshing…") && refreshing.contains("code/"));
    explore_done(
        &mut f.app,
        &home,
        Err(std::io::Error::other("fixture failure")),
    );
    let stale = render(&f.app, 80, 24);
    assert!(stale.contains("Stale listing") && stale.contains("fixture failure"));
    assert!(stale.contains("code/"));
}

#[test]
fn explore_files_toggle_restores_cached_folder_and_discards_late_file_results() {
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;

    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    key(&mut f.app, KeyCode::Char('2'));
    explore_done(&mut f.app, &home, explore(&home));
    let directories = f.app.explore.entries.clone();
    key(&mut f.app, KeyCode::Char('f'));
    assert!(render(&f.app, 80, 24).contains("Searching files…"));
    let request = f.app.explore.request.clone().unwrap();
    let files =
        raccoon_core::explore::largest_files(&home, None, 500, &AtomicBool::new(false)).unwrap();
    explore_done(&mut f.app, &home, Ok(files.entries));
    assert!(render(&f.app, 80, 24).contains("code/web/node_modules/dep/index.js"));

    key(&mut f.app, KeyCode::Char('r'));
    let refresh = f.app.explore.request.clone().unwrap();
    assert_ne!(request.id, refresh.id);
    key(&mut f.app, KeyCode::Backspace);
    assert!(!f.app.explore.files_only);
    assert!(std::sync::Arc::ptr_eq(&f.app.explore.entries, &directories));
    f.app.explore.complete(
        &refresh,
        Ok(raccoon_core::explore::Listing::default()),
        Instant::now(),
    );
    assert!(std::sync::Arc::ptr_eq(&f.app.explore.entries, &directories));
}

#[test]
fn explore_filters_cached_rows_and_restores_selection_on_escape() {
    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    key(&mut f.app, KeyCode::Char('2'));
    explore_done(&mut f.app, &home, explore(&home));
    let original = f.app.explore.entries.clone();
    keys(&mut f.app, "/code");
    assert_eq!(f.app.explore.entries.len(), 1);
    assert!(f.app.explore.entries[0].path.ends_with("code"));
    assert!(f.app.explore.request.is_none());
    key(&mut f.app, KeyCode::Esc);
    assert!(std::sync::Arc::ptr_eq(&f.app.explore.entries, &original));
    keys(&mut f.app, "/min:invalid");
    key(&mut f.app, KeyCode::Enter);
    assert!(render(&f.app, 80, 24).contains("Use min:100"));
    key(&mut f.app, KeyCode::Esc);
    key(&mut f.app, KeyCode::Char('o'));
    assert!(render(&f.app, 80, 24).contains("Sort: modified"));
}

#[test]
fn explore_inspector_shows_file_details_and_dispatches_read_only_actions() {
    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    let file = home.join("code/web/node_modules/dep/index.js");
    key(&mut f.app, KeyCode::Char('2'));
    explore_done(&mut f.app, &home, explore(&home));
    key(&mut f.app, KeyCode::Char('f'));
    explore_done(
        &mut f.app,
        &home,
        Ok(vec![raccoon_core::explore::Entry {
            path: file.clone(),
            is_dir: false,
            bytes: 4096,
            files: 1,
            newest_mtime: NOW,
        }]),
    );
    f.app.explore.logical_size = Some((file.clone(), Some(1_048_576)));
    key(&mut f.app, KeyCode::Char('i'));
    for width in [80, 120] {
        let screen = render(&f.app, width, 24);
        for label in [
            "Details",
            "Allocated: 4.0 KiB",
            "Logical: 1.0 MiB",
            "Modified:",
            "Help ⟨?⟩",
        ] {
            assert!(screen.contains(label), "{label}: {screen}");
        }
    }
    assert_eq!(
        key(&mut f.app, KeyCode::Char('y')),
        Effect::CopyPath(file.clone())
    );
    assert_eq!(
        key(&mut f.app, KeyCode::Char('v')),
        Effect::RevealPath(file.clone())
    );
    key(&mut f.app, KeyCode::Char('p'));
    assert_eq!(f.app.explore.path, file.parent().unwrap());
    assert!(!f.app.explore.files_only);
}

#[test]
fn help_search_finds_shortcuts_and_returns_to_the_full_legend() {
    let mut f = fixture();
    keys(&mut f.app, "?/reveal");
    let screen = render(&f.app, 80, 24);
    assert!(screen.contains("Search keys") && screen.contains("copy path, reveal"));
    assert!(!screen.contains("ask the AI for advice"));
    keys(&mut f.app, "missing");
    assert!(render(&f.app, 80, 24).contains("No shortcuts or legend entries match"));
    key(&mut f.app, KeyCode::Esc);
    assert!(render(&f.app, 80, 24).contains("sizes are estimates"));
}

#[test]
fn pending_and_history_filters_do_not_act_on_hidden_rows() {
    let mut f = fixture();
    queue_for_approval(&mut f.app);
    keys(&mut f.app, "3 /missing");
    key(&mut f.app, KeyCode::Enter);
    assert!(f.app.pending.selected.is_empty());
    assert!(render(&f.app, 80, 24).contains("No pending items match"));
    keys(&mut f.app, "dx");
    assert!(f.app.modal.is_none());
    assert!(exists(&f.app, "code/api/.venv"));
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "/CLAUDE");
    key(&mut f.app, KeyCode::Enter);
    assert!(render(&f.app, 80, 24).contains("Pending (1 of 1)"));
    keys(&mut f.app, "dy");
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "4/missing");
    key(&mut f.app, KeyCode::Enter);
    keys(&mut f.app, "u");
    assert!(f.app.modal.is_none());
    assert!(render(&f.app, 80, 24).contains("No operations match"));
    key(&mut f.app, KeyCode::Esc);
    keys(&mut f.app, "/venv");
    key(&mut f.app, KeyCode::Enter);
    assert_ne!(f.app.history.visible(), [] as [usize; 0]);
}

#[test]
fn explore_location_picker_persists_pins_and_remembers_the_selection() {
    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    let code = home.join("code");
    key(&mut f.app, KeyCode::Char('2'));
    explore_done(&mut f.app, &home, explore(&home));
    f.app.explore.cursor = f
        .app
        .explore
        .entries
        .iter()
        .position(|entry| entry.path == code)
        .unwrap();
    key(&mut f.app, KeyCode::Char('P'));
    let state_file = f.app.session.env.state_dir.join("explore-pins.json");
    let loaded = crate::explore_view::Locations::load(&state_file);
    assert_eq!(loaded.pins, std::slice::from_ref(&home));
    key(&mut f.app, KeyCode::Char(':'));
    let screen = render(&f.app, 80, 24);
    assert!(screen.contains("Go to folder") && screen.contains("Pinned"));
    assert_eq!(
        key(&mut f.app, KeyCode::Enter),
        Effect::JumpPath(home.clone())
    );
    f.app.explore.viewport.set(2);
    f.app.explore.navigate(code.clone(), None);
    explore_done(&mut f.app, &code, explore(&code));
    f.app.explore.navigate(home, None);
    assert_eq!(f.app.explore.entries[f.app.explore.cursor].path, code);
    assert_eq!(f.app.explore.viewport.get(), 2);
}

#[test]
fn explore_volume_separates_filesystem_usage_from_the_visible_listing() {
    let mut f = fixture();
    let home = f.app.session.env.home.clone();
    key(&mut f.app, KeyCode::Char('2'));
    explore_done(&mut f.app, &home, explore(&home));
    assert_eq!(
        key(&mut f.app, KeyCode::Char('V')),
        Effect::VolumeUsage(home)
    );
    f.app.show_volume(raccoon_core::explore::VolumeUsage {
        capacity: 10_240,
        used: 4096,
        available: 5120,
    });
    let screen = render(&f.app, 80, 24);
    for label in [
        "Volume usage",
        "Capacity: 10.0 KiB",
        "Used: 4.0 KiB",
        "Available: 5.0 KiB",
        "Displayed Explore rows",
        "snapshots",
    ] {
        assert!(screen.contains(label), "{label}: {screen}");
    }
}

#[test]
fn clean_docker_report_keeps_daemon_bytes_separate() {
    use raccoon_core::docker::{DockerType, DockerUsage};
    let mut f = fixture();
    f.app.docker = Some(DockerUsage::Ok {
        reclaimable_bytes: 1_048_576,
        by_type: vec![DockerType {
            kind: "Build Cache".to_owned(),
            size_bytes: 2_097_152,
            reclaimable_bytes: 1_048_576,
        }],
        command: "docker system prune",
        note: "",
    });
    assert!(render(&f.app, 80, 24).contains("Docker ⟨D⟩"));
    key(&mut f.app, KeyCode::Char('D'));
    let screen = render(&f.app, 80, 24);
    assert!(screen.contains("Build Cache · 2.0 MiB used · 1.0 MiB reclaimable"));
    assert!(screen.contains("File cleanup totals exclude Docker"));
    key(&mut f.app, KeyCode::Esc);
    f.app.docker = Some(DockerUsage::Unavailable {
        reason: "remote daemon".to_owned(),
    });
    key(&mut f.app, KeyCode::Char('D'));
    assert!(render(&f.app, 80, 24).contains("remote daemon"));
}

#[test]
fn range_selection_reviews_without_confirming_and_details_are_per_view() {
    let mut f = fixture();
    f.app
        .on_key(KeyEvent::new(KeyCode::Down, KeyModifiers::SHIFT));
    assert_eq!(f.app.selected.len(), 2);
    assert!(f.app.selected_bytes() > 0);
    key(&mut f.app, KeyCode::Char('S'));
    let review = render(&f.app, 80, 24);
    assert!(review.contains("Review 2 items for removal"));
    assert!(matches!(f.app.modal, Some(Modal::Notice { .. })));
    key(&mut f.app, KeyCode::Char('y'));
    assert!(exists(&f.app, "code/web/node_modules"));
    key(&mut f.app, KeyCode::Char('I'));
    assert!(!render(&f.app, 80, 24).contains("╭ Details"));
    key(&mut f.app, KeyCode::Char('2'));
    assert!(!f.app.hidden_details.contains(&View::Explore));
    key(&mut f.app, KeyCode::Char('1'));
    assert!(!render(&f.app, 80, 24).contains("╭ Details"));
    key(&mut f.app, KeyCode::Char('I'));
    assert!(render(&f.app, 80, 24).contains("╭ Details"));
}
