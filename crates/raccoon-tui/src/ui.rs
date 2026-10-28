//! Rendering. Text that comes from the filesystem, the journal or the
//! pending queue (paths, reasons, agent names, operation ids) is passed
//! through `sanitize_display` before it reaches the terminal.

use std::fmt::Write as _;
use std::sync::atomic::Ordering;

use raccoon_core::config::{Action, RemoveMode};
use raccoon_core::git::GitStatus;
use raccoon_core::journal::Outcome;
use raccoon_core::rules::Risk;
use raccoon_core::util::{human_bytes, sanitize_display, serde_name};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, Borders, Cell, Clear, Paragraph, Row as TableRow, Table, TableState, Wrap,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::{App, DialogLine, Modal, Pane, View, outcome_summary};

/// The smallest terminal the layout is designed for.
pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 20;

/// Colors are decoration only: every risk and action is also written out.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub color: bool,
}

impl Theme {
    fn fg(self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }

    fn risk(self, risk: Risk) -> Style {
        self.fg(match risk {
            Risk::Regenerable => Color::Green,
            Risk::Redownloadable => Color::Yellow,
            Risk::Review | Risk::Protected => Color::Magenta,
        })
    }

    fn action(self, action: Action) -> Style {
        self.fg(match action {
            Action::Auto => Color::Green,
            Action::Ask => Color::Yellow,
            Action::Never => Color::Red,
        })
    }

    /// The cursor row of the focused list.
    fn highlight(self) -> Style {
        if self.color {
            Style::new()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD)
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }

    /// The cursor row of a list that does not have focus.
    fn dim_highlight() -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }

    fn border(self, focused: bool) -> Style {
        match (focused, self.color) {
            (true, true) => Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
            (true, false) => Style::new().add_modifier(Modifier::BOLD),
            (false, _) => Style::new(),
        }
    }
}

pub fn render(frame: &mut Frame, app: &App, theme: Theme) {
    let area = frame.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let text = format!(
            "Terminal too small: {}x{}.\nraccoon needs at least {MIN_WIDTH}x{MIN_HEIGHT}.\nPress q to quit.",
            area.width, area.height
        );
        frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: true }), area);
        return;
    }
    let [header, body, status, keys] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);

    render_header(frame, header, app, theme);
    match app.view {
        View::Clean => render_clean(frame, body, app, theme),
        View::Explore => render_explore(frame, body, app, theme),
        View::Pending => render_pending(frame, body, app, theme),
        View::History => render_history(frame, body, app, theme),
    }
    frame.render_widget(Paragraph::new(status_line(app)), status);
    frame.render_widget(Paragraph::new(key_hints(app)), keys);
    if let Some(modal) = &app.modal {
        render_modal(frame, modal, theme);
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let mut spans = vec![Span::styled(" raccoon ", theme.border(true))];
    for (n, view) in View::ALL.iter().enumerate() {
        let title = if *view == View::Pending && !app.pending.entries.is_empty() {
            format!(
                " {} {} ({}) ",
                n + 1,
                view.title(),
                app.pending.entries.len()
            )
        } else {
            format!(" {} {} ", n + 1, view.title())
        };
        let style = if *view == app.view {
            theme.highlight()
        } else {
            Style::new()
        };
        spans.push(Span::styled(title, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn status_line(app: &App) -> String {
    if app.scanning {
        let p = &app.progress;
        return format!(
            " Scanning… {} directories walked, {} measured. Esc cancels.",
            p.dirs.load(Ordering::Relaxed),
            human_bytes(p.bytes.load(Ordering::Relaxed))
        );
    }
    if !app.status.is_empty() {
        return format!(" {}", sanitize_display(&app.status));
    }
    match app.view {
        View::Clean if app.scanned => {
            // `≈`: sizes are estimates (clones and hard links may free less).
            let mut line = format!(
                " ≈{} in {} · selected {} ({}) · sort {}",
                human_bytes(app.rows.iter().map(|r| r.item.bytes).sum()),
                count(app.rows.len()),
                human_bytes(app.selected_bytes()),
                app.selected.len(),
                app.sort.label()
            );
            if !app.filter.is_empty() {
                let _ = write!(line, " · filter: {}", sanitize_display(&app.filter));
            }
            if app.warnings > 0 {
                let _ = write!(
                    line,
                    " · {} not fully scanned",
                    count_word(app.warnings, "location")
                );
            }
            line
        }
        View::Clean => " Press r to scan.".to_owned(),
        _ => String::new(),
    }
}

fn key_hints(app: &App) -> &'static str {
    match app.view {
        View::Clean => " space select  a auto  d remove  / filter  o sort  r scan  ? help  q quit",
        View::Explore => " enter open  backspace up  read-only view  ? help  q quit",
        View::Pending => " space select  d approve  x reject  ? help  q quit",
        View::History => " u put back from Trash  ? help  q quit",
    }
}

fn count(n: usize) -> String {
    count_word(n, "item")
}

fn count_word(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

fn block(title: &str, focused: bool, theme: Theme) -> Block<'static> {
    let title = if focused {
        format!(" ▶ {title} ")
    } else {
        format!(" {title} ")
    };
    Block::new()
        .borders(Borders::ALL)
        .title(title)
        .border_style(theme.border(focused))
}

/// Shortens `text` to `width` terminal columns, keeping the end (the most
/// specific part of a path).
pub fn tail(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut kept = Vec::new();
    let mut used = 1; // the ellipsis
    for c in text.chars().rev() {
        let w = c.width().unwrap_or(0);
        if used + w > width {
            break;
        }
        used += w;
        kept.push(c);
    }
    kept.reverse();
    format!("…{}", kept.into_iter().collect::<String>())
}

/// Shortens `text` to `width` terminal columns, keeping the start.
pub fn head(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_owned();
    }
    if width == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut used = 1;
    for c in text.chars() {
        let w = c.width().unwrap_or(0);
        if used + w > width {
            break;
        }
        used += w;
        out.push(c);
    }
    out.push('…');
    out
}

fn right(text: String) -> Cell<'static> {
    Cell::from(Line::from(text).right_aligned())
}

fn bold_header(cells: Vec<Cell<'static>>) -> TableRow<'static> {
    TableRow::new(cells).style(Style::new().add_modifier(Modifier::BOLD))
}

fn row_style(theme: Theme, focused: bool) -> Style {
    if focused {
        theme.highlight()
    } else {
        Theme::dim_highlight()
    }
}

fn render_clean(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let wide = area.width >= 120;
    let (left, middle, details) = if wide {
        let [l, m, d] = Layout::horizontal([
            Constraint::Length(26),
            Constraint::Min(40),
            Constraint::Length(44),
        ])
        .areas(area);
        (l, m, d)
    } else {
        let details_height = (area.height / 3).clamp(7, 12);
        let [top, d] =
            Layout::vertical([Constraint::Min(6), Constraint::Length(details_height)]).areas(area);
        let [l, m] = Layout::horizontal([Constraint::Length(24), Constraint::Min(30)]).areas(top);
        (l, m, d)
    };
    render_categories(frame, left, app, theme);
    render_items(frame, middle, app, theme);
    render_details(frame, details, app, theme);
}

fn render_categories(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let focused = app.pane == Pane::Categories;
    let name_width = usize::from(area.width).saturating_sub(2 + 10 + 1);
    let rows: Vec<TableRow> = app
        .categories()
        .iter()
        .map(|c| {
            let name = c
                .category
                .map_or_else(|| "All".to_owned(), |cat| serde_name(&cat));
            TableRow::new(vec![
                Cell::from(head(&name, name_width)),
                right(human_bytes(c.bytes)),
            ])
        })
        .collect();
    let table = Table::new(rows, [Constraint::Min(8), Constraint::Length(10)])
        .block(block("Categories", focused, theme))
        .row_highlight_style(row_style(theme, focused));
    let mut state = TableState::default().with_selected(Some(app.category_index()));
    frame.render_stateful_widget(table, area, &mut state);
}

fn render_items(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let focused = app.pane == Pane::Items;
    let visible = app.visible();
    let title = format!("Items ({})", visible.len());
    if !app.scanned || visible.is_empty() {
        let text = if !app.scanned {
            if app.scanning {
                "Scanning…"
            } else {
                "Press r to scan."
            }
        } else if app.filter.is_empty() {
            "Nothing to clean here."
        } else {
            "No items match the filter. Press / to change it or Esc to clear it."
        };
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: true })
                .block(block(&title, focused, theme)),
            area,
        );
        return;
    }
    // Fixed columns: mark 3, size 10, risk 14, action 6, four gaps and the
    // borders; the path gets the rest.
    let path_width = usize::from(area.width).saturating_sub(3 + 10 + 14 + 6 + 4 + 2);
    let rows: Vec<TableRow> = visible
        .iter()
        .map(|&i| {
            let row = &app.rows[i];
            let mark = if row.action == Action::Never {
                " - "
            } else if app.selected.contains(&row.item.id) {
                "[x]"
            } else {
                "[ ]"
            };
            TableRow::new(vec![
                Cell::from(mark),
                right(human_bytes(row.item.bytes)),
                Cell::from(Span::styled(
                    row.item.risk.as_str(),
                    theme.risk(row.item.risk),
                )),
                Cell::from(Span::styled(
                    serde_name(&row.action),
                    theme.action(row.action),
                )),
                Cell::from(tail(&app.show(&row.item.path), path_width)),
            ])
        })
        .collect();
    let header = bold_header(vec![
        Cell::from(""),
        right("SIZE".to_owned()),
        Cell::from("RISK"),
        Cell::from("ACTION"),
        Cell::from("PATH"),
    ]);
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Length(6),
            Constraint::Min(10),
        ],
    )
    .header(header)
    .block(block(&title, focused, theme))
    .row_highlight_style(row_style(theme, focused));
    let mut state = TableState::default().with_selected(Some(app.cursor));
    frame.render_stateful_widget(table, area, &mut state);
}

fn age_text(now: i64, mtime: i64) -> String {
    match (now - mtime).max(0) / 86_400 {
        0 => "changed today".to_owned(),
        1 => "changed 1 day ago".to_owned(),
        n => format!("changed {n} days ago"),
    }
}

fn render_details(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let Some(row) = app.current() else {
        frame.render_widget(
            Paragraph::new("Select an item to see why raccoon would or would not clean it.")
                .wrap(Wrap { trim: true })
                .block(block("Details", false, theme)),
            area,
        );
        return;
    };
    let item = &row.item;
    let rule = app.session.catalog.get(&item.rule_id);
    let mode = match app.session.config.remove_mode(item.risk) {
        RemoveMode::Delete => "deleted permanently",
        RemoveMode::Trash => "moved to Trash",
    };
    // Most important first: the narrow layout only shows the top lines.
    let mut lines = vec![
        Line::from(app.show(&item.path)),
        Line::from(vec![
            Span::raw("Action: "),
            Span::styled(serde_name(&row.action), theme.action(row.action)),
            Span::raw(format!(" · {}", sanitize_display(&row.reason))),
        ]),
        Line::from(format!(
            "{} · {} · {} · would be {mode}",
            human_bytes(item.bytes),
            count_word(usize::try_from(item.files).unwrap_or(usize::MAX), "file"),
            age_text(app.now, item.newest_mtime)
        )),
        Line::from(vec![
            Span::raw("Risk: "),
            Span::styled(item.risk.as_str(), theme.risk(item.risk)),
            Span::raw(format!(
                " · {}",
                rule.map_or(item.rule_id.clone(), |r| sanitize_display(&r.description))
            )),
        ]),
    ];
    if let Some(git) = &item.git {
        lines.push(Line::from(match git {
            GitStatus::Untracked => "Git: nothing tracked".to_owned(),
            GitStatus::Tracked => "Git: contains tracked files".to_owned(),
            GitStatus::Unknown { reason } => format!("Git: unknown ({})", sanitize_display(reason)),
        }));
    }
    // A one-step trace only repeats the Action line.
    if let Some(decision) = app.current_decision().filter(|d| d.trace.len() > 1) {
        lines.push(Line::from("Why:").style(Style::new().add_modifier(Modifier::BOLD)));
        for step in &decision.trace {
            lines.push(Line::from(format!(
                "  {} → {}: {}",
                step.source.as_str(),
                serde_name(&step.action),
                sanitize_display(&step.detail)
            )));
        }
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block("Details", false, theme)),
        area,
    );
}

fn render_explore(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let ex = &app.explore;
    let total: u64 = ex.entries.iter().map(|e| e.bytes).sum();
    let suffix = format!(" · {} · read-only", human_bytes(total));
    let room = usize::from(area.width).saturating_sub(suffix.width() + 8);
    let title = format!("{}{suffix}", tail(&app.show(&ex.path), room));
    if ex.loading || ex.entries.is_empty() {
        let text = if ex.loading {
            "Measuring…".to_owned()
        } else if let Some(e) = &ex.error {
            format!("Cannot read this directory: {}", sanitize_display(e))
        } else {
            "Empty directory.".to_owned()
        };
        frame.render_widget(Paragraph::new(text).block(block(&title, true, theme)), area);
        return;
    }
    let name_width = usize::from(area.width).saturating_sub(10 + 9 + 2 + 2);
    let rows: Vec<TableRow> = ex
        .entries
        .iter()
        .map(|e| {
            let name = e
                .path
                .file_name()
                .map_or_else(String::new, |n| sanitize_display(&n.to_string_lossy()));
            let suffix = if e.is_dir { "/" } else { "" };
            TableRow::new(vec![
                right(human_bytes(e.bytes)),
                right(e.files.to_string()),
                Cell::from(head(&format!("{name}{suffix}"), name_width)),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(10),
            Constraint::Length(9),
            Constraint::Min(10),
        ],
    )
    .header(bold_header(vec![
        right("SIZE".to_owned()),
        right("FILES".to_owned()),
        Cell::from("NAME"),
    ]))
    .block(block(&title, true, theme))
    .row_highlight_style(theme.highlight());
    let mut state = TableState::default().with_selected(Some(ex.cursor));
    frame.render_stateful_widget(table, area, &mut state);
}

fn split_list_details(area: Rect) -> (Rect, Rect) {
    let [list, details] = Layout::vertical([Constraint::Min(5), Constraint::Length(7)]).areas(area);
    (list, details)
}

fn render_pending(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let p = &app.pending;
    let title = format!("Waiting for your approval ({})", p.entries.len());
    if p.entries.is_empty() {
        frame.render_widget(
            Paragraph::new(
                "No items are waiting for approval. Agents queue items here when your policy says ask.",
            )
            .wrap(Wrap { trim: true })
            .block(block(&title, true, theme)),
            area,
        );
        return;
    }
    let (list, details) = split_list_details(area);
    let path_width = usize::from(list.width).saturating_sub(3 + 10 + 14 + 16 + 5 + 2);
    let rows: Vec<TableRow> = p
        .entries
        .iter()
        .zip(&p.present)
        .map(|(e, present)| {
            let mark = if p.selected.contains(&e.item.id) {
                "[x]"
            } else {
                "[ ]"
            };
            let gone = if *present { "" } else { " (gone)" };
            TableRow::new(vec![
                Cell::from(mark),
                right(human_bytes(e.item.bytes)),
                Cell::from(Span::styled(e.item.risk.as_str(), theme.risk(e.item.risk))),
                Cell::from(head(&sanitize_display(&e.requested_by.to_string()), 16)),
                Cell::from(tail(
                    &format!("{}{gone}", app.show(&e.item.path)),
                    path_width,
                )),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(10),
            Constraint::Length(14),
            Constraint::Length(16),
            Constraint::Min(10),
        ],
    )
    .header(bold_header(vec![
        Cell::from(""),
        right("SIZE".to_owned()),
        Cell::from("RISK"),
        Cell::from("REQUESTED BY"),
        Cell::from("PATH"),
    ]))
    .block(block(&title, true, theme))
    .row_highlight_style(theme.highlight());
    let mut state = TableState::default().with_selected(Some(p.cursor));
    frame.render_stateful_widget(table, list, &mut state);

    let lines = p.entries.get(p.cursor).map_or_else(Vec::new, |e| {
        let mode = match app.session.config.remove_mode(e.item.risk) {
            RemoveMode::Delete => "deleted permanently",
            RemoveMode::Trash => "moved to Trash",
        };
        vec![
            Line::from(app.show(&e.item.path)),
            Line::from(format!("Why it needs you: {}", sanitize_display(&e.reason))),
            Line::from(format!(
                "{} · {} · would be {mode} · requested by {}",
                human_bytes(e.item.bytes),
                e.item.risk.as_str(),
                sanitize_display(&e.requested_by.to_string())
            )),
        ]
    });
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(block("Details", false, theme)),
        details,
    );
}

fn render_history(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let h = &app.history;
    if h.ops.is_empty() {
        frame.render_widget(
            Paragraph::new("No cleanup history yet.").block(block("History", true, theme)),
            area,
        );
        return;
    }
    let (list, details) = split_list_details(area);
    let rows: Vec<TableRow> = h
        .ops
        .iter()
        .map(|op| {
            let when = u64::try_from(op.at)
                .map(|s| {
                    humantime::format_rfc3339_seconds(
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(s),
                    )
                    .to_string()
                })
                .unwrap_or_default();
            TableRow::new(vec![
                Cell::from(head(&sanitize_display(&op.op_id), 20)),
                Cell::from(when),
                Cell::from(head(&sanitize_display(&op.actor.to_string()), 16)),
                right(human_bytes(op.freed_bytes)),
                Cell::from(head(
                    &outcome_summary(&op.counts),
                    usize::from(list.width).saturating_sub(70),
                )),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(20),
            Constraint::Length(20),
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Min(10),
        ],
    )
    .header(bold_header(vec![
        Cell::from("OPERATION"),
        Cell::from("WHEN (UTC)"),
        Cell::from("ACTOR"),
        right("FREED".to_owned()),
        Cell::from("OUTCOMES"),
    ]))
    .block(block("History", true, theme))
    .row_highlight_style(theme.highlight());
    let mut state = TableState::default().with_selected(Some(h.cursor));
    frame.render_stateful_widget(table, list, &mut state);

    let width = usize::from(details.width).saturating_sub(2);
    let rows = usize::from(details.height.saturating_sub(2));
    let lines: Vec<Line> = h.ops.get(h.cursor).map_or_else(Vec::new, |op| {
        let restorable = h.restorable(op);
        let mut lines = Vec::new();
        if !restorable.is_empty() {
            lines.push(Line::from(format!(
                "{} can be put back with u.",
                count(restorable.len())
            )));
        }
        // Restorable items first: they are what u acts on.
        let mut entries: Vec<_> = op.entries.iter().collect();
        entries.sort_by_key(|e| !restorable.iter().any(|r| std::ptr::eq(*r, *e)));
        let room = rows.saturating_sub(lines.len());
        let shown = if entries.len() > room {
            room.saturating_sub(1)
        } else {
            entries.len()
        };
        for e in &entries[..shown] {
            let what = match &e.outcome {
                Outcome::Trashed { .. } => "trashed",
                other => other.kind().as_str(),
            };
            let prefix = format!("{:<15} ", what.replace('_', " "));
            lines.push(Line::from(format!(
                "{prefix}{}",
                tail(&app.show(&e.path), width.saturating_sub(prefix.width()))
            )));
        }
        if shown < entries.len() {
            lines.push(Line::from(format!("… and {} more", entries.len() - shown)));
        }
        lines
    });
    frame.render_widget(
        Paragraph::new(lines).block(block("Items", false, theme)),
        details,
    );
}

const HELP: &[(&str, &str)] = &[
    ("1-4", "switch view: Clean, Explore, Pending, History"),
    ("j/k ↑/↓", "move; g/G top/bottom; PgUp/PgDn page"),
    ("h/l tab", "focus categories / items"),
    ("space", "select or unselect an item"),
    ("a / A", "select every auto item / clear selection"),
    ("d", "remove the selection (or the highlighted item)"),
    ("y", "confirm in a dialog; any other key cancels"),
    ("/  Esc", "filter by path / clear the filter"),
    ("o", "cycle sort: size, age, risk"),
    ("r", "scan again; Esc cancels a running scan"),
    ("x", "Pending: reject (nothing is removed)"),
    ("u", "History: put trashed items back"),
    ("q", "quit"),
];

const GLOSSARY: &[&str] = &[
    "Risk: regenerable rebuilds itself; redownloadable needs a fetch or",
    "rebuild; review may hold your data. Action: auto is removed without",
    "asking, ask needs you, never is kept. ≈ sizes are estimates.",
];

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width.saturating_sub(2));
    let height = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width - width) / 2,
        y: area.y + (area.height - height) / 2,
        width,
        height,
    }
}

/// Renders a dialog line within `width` columns: item paths are shortened
/// from the left so the line never wraps.
fn dialog_line(line: &DialogLine, width: usize) -> Line<'static> {
    match line {
        DialogLine::Text(t) => Line::from(head(&sanitize_display(t), width)),
        DialogLine::Heading(t) => Line::from(head(&sanitize_display(t), width))
            .style(Style::new().add_modifier(Modifier::BOLD)),
        DialogLine::Item { bytes, path, note } => {
            let size = if *bytes > 0 {
                format!("{:>10}  ", human_bytes(*bytes))
            } else {
                String::new()
            };
            let note = if note.is_empty() {
                String::new()
            } else {
                format!("  ({})", sanitize_display(note))
            };
            // The path keeps at least two thirds of the line; the note gets
            // whatever the path leaves.
            let fixed = 2 + size.width();
            let path_room = width.saturating_sub(fixed + note.width().min(width / 3));
            let path = tail(&sanitize_display(path), path_room);
            let note = head(&note, width.saturating_sub(fixed + path.width()));
            Line::from(format!("  {size}{path}{note}"))
        }
    }
}

/// Fits a dialog into `max` rows by dropping item rows from the end, never
/// headings, totals or notes: those carry the decision. Each run of dropped
/// items becomes one "… and N more" line.
fn fit_dialog(lines: &[DialogLine], max: usize) -> Vec<DialogLine> {
    let items = lines
        .iter()
        .filter(|l| matches!(l, DialogLine::Item { .. }))
        .count();
    let mut drop = 0;
    // At most one "… and N more" line per group, and dialogs have at most
    // three groups.
    let fits = |drop: usize| lines.len() - drop + if drop > 0 { 3 } else { 0 } <= max;
    while drop < items && !fits(drop) {
        drop += 1;
    }
    if drop == 0 {
        return lines.to_vec();
    }
    // Item indexes to drop: the last `drop` items in the dialog.
    let dropped: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| matches!(l, DialogLine::Item { .. }))
        .map(|(i, _)| i)
        .rev()
        .take(drop)
        .collect();
    let mut out = Vec::new();
    let mut run = 0;
    for (i, line) in lines.iter().enumerate() {
        if dropped.contains(&i) {
            run += 1;
            continue;
        }
        if run > 0 {
            out.push(DialogLine::Text(format!("  … and {run} more")));
            run = 0;
        }
        out.push(line.clone());
    }
    if run > 0 {
        out.push(DialogLine::Text(format!("  … and {run} more")));
    }
    out
}

fn render_modal(frame: &mut Frame, modal: &Modal, theme: Theme) {
    let area = frame.area();
    // Nearly full width on small terminals, three quarters on large ones.
    let width = if area.width <= 100 {
        area.width.saturating_sub(4)
    } else {
        (area.width * 3 / 4).clamp(96, 120)
    };
    let inner = usize::from(width).saturating_sub(2);
    let max_body = usize::from(area.height.saturating_sub(2 + 2 + 2));
    let (title, mut lines, footer): (String, Vec<Line>, &str) = match modal {
        Modal::Help => (
            "Keys".to_owned(),
            HELP.iter()
                .map(|(k, v)| Line::from(head(&format!("{k:<9} {v}"), inner)))
                .chain(std::iter::once(Line::from("")))
                .chain(GLOSSARY.iter().map(|l| Line::from(head(l, inner))))
                .collect(),
            "any key to close",
        ),
        Modal::Filter(text) => (
            "Filter by path".to_owned(),
            vec![Line::from(tail(
                &format!("{}▏", sanitize_display(text)),
                inner,
            ))],
            "enter to apply, esc to cancel",
        ),
        Modal::Confirm(c) => (
            sanitize_display(&c.title),
            fit_dialog(&c.lines, max_body)
                .iter()
                .map(|l| dialog_line(l, inner))
                .collect(),
            "y to confirm · any other key cancels",
        ),
        Modal::Notice { title, lines } => (
            sanitize_display(title),
            fit_dialog(lines, max_body)
                .iter()
                .map(|l| dialog_line(l, inner))
                .collect(),
            if title.ends_with('…') {
                "please wait"
            } else {
                "any key to close"
            },
        ),
    };
    // Last resort for text-only dialogs (help) on short terminals.
    if lines.len() > max_body {
        let hidden = lines.len() - max_body + 1;
        lines.truncate(max_body - 1);
        lines.push(Line::from(format!("… and {hidden} more lines")));
    }
    let height = u16::try_from(lines.len())
        .unwrap_or(u16::MAX)
        .saturating_add(4);
    let rect = centered(area, width, height);
    let danger = matches!(modal, Modal::Confirm(_));
    let border = if danger && theme.color {
        Style::new().fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        theme.border(true)
    };
    let block = Block::new()
        .borders(Borders::ALL)
        .title(format!(" {} ", head(&title, inner.saturating_sub(2))))
        .border_style(border);
    let body = block.inner(rect);
    frame.render_widget(Clear, rect);
    frame.render_widget(block, rect);
    let [text, footer_area] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(body);
    frame.render_widget(Paragraph::new(lines), text);
    frame.render_widget(
        Paragraph::new(footer).style(Style::new().add_modifier(Modifier::BOLD)),
        footer_area,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fitting_a_dialog_keeps_headings_totals_and_notes() {
        let item = |n: u64| DialogLine::Item {
            bytes: n,
            path: format!("~/p{n}"),
            note: String::new(),
        };
        let mut lines = vec![DialogLine::Heading("Delete".to_owned())];
        lines.extend((1..=10).map(item));
        lines.push(DialogLine::Heading("Trash".to_owned()));
        lines.push(item(99));
        lines.push(DialogLine::Text("Total".to_owned()));
        lines.push(DialogLine::Text("1 item needs your approval".to_owned()));
        let fitted = fit_dialog(&lines, 10);
        assert!(fitted.len() <= 10, "{fitted:?}");
        for keep in ["Delete", "Trash", "Total", "1 item needs your approval"] {
            assert!(
                format!("{fitted:?}").contains(keep),
                "{keep} dropped: {fitted:?}"
            );
        }
        assert!(format!("{fitted:?}").contains("more"));
        assert_eq!(fit_dialog(&lines, 50), lines);
    }

    #[test]
    fn truncation_respects_display_width() {
        assert_eq!(tail("abcdef", 4), "…def");
        assert_eq!(tail("短い名前のフォルダ", 7), "…ォルダ");
        assert!(tail("短い名前のフォルダ", 7).width() <= 7);
        assert_eq!(head("abcdef", 4), "abc…");
        assert_eq!(head("abc", 4), "abc");
        assert_eq!(tail("x", 0), "");
    }
}
