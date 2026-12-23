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
    Block, BorderType, Borders, Cell, Clear, HighlightSpacing, Paragraph, Row as TableRow, Table,
    TableState, Wrap,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};

use crate::app::{App, DialogLine, GroupRow, Line as ItemLine, Modal, Pane, View, outcome_summary};
use crate::theme_config::{Attributes, Overrides};

/// The smallest terminal the layout is designed for.
pub const MIN_WIDTH: u16 = 80;
pub const MIN_HEIGHT: u16 = 20;

const CURSOR_BACKGROUND: Color = Color::Indexed(237);

/// Colors are decoration only: every risk and action is also written out.
#[derive(Debug, Clone, Copy)]
pub struct Theme {
    pub color: bool,
    pub palette: Palette,
    pub overrides: Overrides,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Palette {
    #[default]
    Terminal,
    Light,
    Dark,
    CatppuccinMocha,
    CatppuccinLatte,
    Dracula,
}

impl Palette {
    pub fn parse(value: &str) -> Result<Self, String> {
        match value {
            "" | "terminal" => Ok(Self::Terminal),
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            "catppuccin-mocha" => Ok(Self::CatppuccinMocha),
            "catppuccin-latte" => Ok(Self::CatppuccinLatte),
            "dracula" => Ok(Self::Dracula),
            _ => Err(
                "expected terminal, light, dark, catppuccin-mocha, catppuccin-latte, or dracula"
                    .to_owned(),
            ),
        }
    }

    // Background, text, selection, green, amber, purple, red, accent, muted.
    const fn colors(self) -> Option<[u32; 9]> {
        match self {
            Self::CatppuccinMocha => Some([
                0x001e_1e2e,
                0x00cd_d6f4,
                0x0031_3244,
                0x00a6_e3a1,
                0x00f9_e2af,
                0x00cb_a6f7,
                0x00f3_8ba8,
                0x0089_b4fa,
                0x00a6_adc8,
            ]),
            Self::CatppuccinLatte => Some([
                0x00ef_f1f5,
                0x004c_4f69,
                0x00dc_e0e8,
                0x0039_7224,
                0x0082_5316,
                0x0088_39ef,
                0x00a9_1d45,
                0x001e_66f5,
                0x0064_6780,
            ]),
            Self::Dracula => Some([
                0x0028_2a36,
                0x00f8_f8f2,
                0x0044_475a,
                0x0050_fa7b,
                0x00f1_fa8c,
                0x00bd_93f9,
                0x00ff_6e6e,
                0x008b_e9fd,
                0x00a2_acd0,
            ]),
            _ => None,
        }
    }
}

fn rgb(value: u32) -> Color {
    let [_, r, g, b] = value.to_be_bytes();
    Color::Rgb(r, g, b)
}

impl Theme {
    fn fg(self, color: Color) -> Style {
        if self.color {
            let override_style = match color {
                Color::Green => self.overrides.safe_color,
                Color::Yellow => self.overrides.caution_color,
                Color::Magenta => self.overrides.review_color,
                Color::Red => self.overrides.danger_color,
                _ => None,
            };
            if let Some(style) = override_style {
                return style.foreground();
            }
            if let Some(colors) = self.palette.colors() {
                return Style::new().fg(match color {
                    Color::Green => rgb(colors[3]),
                    Color::Yellow => rgb(colors[4]),
                    Color::Magenta => rgb(colors[5]),
                    Color::Red => rgb(colors[6]),
                    Color::Cyan => rgb(colors[7]),
                    Color::DarkGray => rgb(colors[8]),
                    _ => color,
                });
            }
            Style::new().fg(match (self.palette, color) {
                (Palette::Light, Color::Green) => Color::Rgb(22, 100, 61),
                (Palette::Light, Color::Yellow) => Color::Rgb(122, 74, 17),
                (Palette::Light, Color::Magenta) => Color::Rgb(116, 52, 127),
                (Palette::Light, Color::Red) => Color::Rgb(157, 40, 53),
                (Palette::Light, Color::Cyan) => Color::Rgb(22, 86, 119),
                (Palette::Light, Color::DarkGray) => Color::Rgb(91, 102, 118),
                (Palette::Dark, Color::Green) => Color::Rgb(132, 223, 171),
                (Palette::Dark, Color::Yellow) => Color::Rgb(245, 204, 128),
                (Palette::Dark, Color::Magenta) => Color::Rgb(232, 156, 222),
                (Palette::Dark, Color::Red) => Color::Rgb(255, 150, 159),
                (Palette::Dark, Color::Cyan) => Color::Rgb(135, 208, 255),
                (Palette::Dark, Color::DarkGray) => Color::Rgb(167, 180, 199),
                _ => color,
            })
        } else {
            Style::new()
        }
    }

    fn base(self) -> Style {
        if !self.color {
            return Style::new();
        }
        let base = if let Some(colors) = self.palette.colors() {
            Style::new().fg(rgb(colors[1])).bg(rgb(colors[0]))
        } else {
            match (self.color, self.palette) {
                (true, Palette::Light) => Style::new()
                    .fg(Color::Rgb(27, 35, 49))
                    .bg(Color::Rgb(249, 250, 252)),
                (true, Palette::Dark) => Style::new()
                    .fg(Color::Rgb(223, 231, 242))
                    .bg(Color::Rgb(19, 26, 39)),
                _ => Style::new(),
            }
        };
        base.patch(
            self.overrides
                .foreground_color
                .map_or_else(Style::new, Attributes::foreground),
        )
        .patch(
            self.overrides
                .background_color
                .map_or_else(Style::new, Attributes::background),
        )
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
            let base = Style::new()
                .bg(match self.palette {
                    Palette::Terminal => CURSOR_BACKGROUND,
                    Palette::Light => Color::Rgb(218, 230, 248),
                    Palette::Dark => Color::Rgb(42, 58, 84),
                    _ => self
                        .palette
                        .colors()
                        .map_or(CURSOR_BACKGROUND, |colors| rgb(colors[2])),
                })
                .add_modifier(Modifier::BOLD);
            let selection = if let Some(foreground) = self.overrides.selected_line_fg_color {
                Style {
                    bg: base.bg,
                    ..foreground.foreground()
                }
            } else {
                base
            };
            selection.patch(
                self.overrides
                    .selected_line_bg_color
                    .map_or_else(Style::new, Attributes::background),
            )
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }

    /// The cursor row of a list that does not have focus.
    fn dim_highlight() -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }

    fn border(self, focused: bool) -> Style {
        if self.color
            && let Some(style) = if focused {
                self.overrides.active_border_color
            } else {
                self.overrides.inactive_border_color
            }
        {
            return style.foreground();
        }
        match (focused, self.color) {
            (true, true) => self.fg(Color::Cyan).add_modifier(Modifier::BOLD),
            (true, false) => Style::new().add_modifier(Modifier::BOLD),
            (false, true) => self.fg(Color::DarkGray),
            (false, false) => Style::new(),
        }
    }

    fn shortcut(self) -> Style {
        if self.color
            && let Some(style) = self.overrides.options_text_color
        {
            style.foreground()
        } else {
            self.fg(Color::Cyan).add_modifier(Modifier::BOLD)
        }
    }
}

pub fn render(frame: &mut Frame, app: &App, theme: Theme) {
    let area = frame.area();
    frame.render_widget(Block::new().style(theme.base()), area);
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
        View::Duplicates => render_duplicates(frame, body, app, theme),
    }
    if theme.color {
        // Keep default-colored text readable on the fixed cursor background
        // even when the terminal's default foreground is dark.
        for cell in &mut frame.buffer_mut().content {
            if cell.bg == CURSOR_BACKGROUND && cell.fg == Color::Reset {
                cell.fg = Color::White;
            }
        }
    }
    frame.render_widget(Paragraph::new(status_line(app)), status);
    frame.render_widget(Paragraph::new(key_hints(app, keys.width, theme)), keys);
    if let Some(modal) = &app.modal {
        render_modal(frame, modal, theme, &app.keymap);
    }
}

fn render_header(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let mut spans = vec![Span::styled(" raccoon ", theme.border(true))];
    for (n, view) in View::ALL.iter().enumerate() {
        let title = tab_text(app, n, *view);
        let style = if *view == app.view {
            theme
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD | Modifier::REVERSED)
        } else {
            Style::new()
        };
        spans.push(Span::styled(title, style));
    }
    frame.render_widget(Paragraph::new(Line::from(spans)), area);
}

fn tab_text(app: &App, index: usize, view: View) -> String {
    if view == View::Pending && !app.pending.entries.is_empty() {
        format!(
            " {} {} ({}) ",
            index + 1,
            view.title(),
            app.pending.entries.len()
        )
    } else {
        format!(" {} {} ", index + 1, view.title())
    }
}

pub fn tab_at(app: &App, column: u16) -> Option<usize> {
    let mut start = " raccoon ".width();
    for (index, view) in View::ALL.iter().enumerate() {
        let end = start + tab_text(app, index, *view).width();
        if (start..end).contains(&usize::from(column)) {
            return Some(index);
        }
        start = end;
    }
    None
}

fn status_line(app: &App) -> String {
    if app.view == View::Explore {
        if !app.status.is_empty() {
            return format!(" {}", sanitize_display(&app.status));
        }
        let explore = &app.explore;
        if explore.refreshing() {
            return " Refreshing…".to_owned();
        }
        let stale = if explore.stale {
            " Stale listing · r to refresh"
        } else {
            ""
        };
        let order = match explore.order {
            raccoon_core::explore::EntryOrder::Size => "size",
            raccoon_core::explore::EntryOrder::Modified => "modified",
            raccoon_core::explore::EntryOrder::Name => "name",
        };
        if explore.error.is_none() && !explore.loading() && !explore.stale {
            return if explore.filter.text.trim().is_empty() {
                format!(" Sort: {order}")
            } else {
                format!(
                    " Sort: {order} · Filter: {}",
                    sanitize_display(&explore.filter.text)
                )
            };
        }
        return match (&explore.error, explore.entries.is_empty() && !explore.stale) {
            (Some(error), false) => format!("{stale} · {}", sanitize_display(error)),
            _ => stale.to_owned(),
        };
    }
    if let Some(asking) = &app.asking {
        return format!(
            " Asking {} about {}… {} s · Esc cancels",
            asking.backend,
            count(asking.items),
            asking.started.elapsed().as_secs()
        );
    }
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
    if app.view == View::Pending && !app.pending.selected.is_empty() {
        let bytes = app
            .pending
            .entries
            .iter()
            .filter(|e| app.pending.selected.contains(&e.item.id))
            .map(|e| e.item.bytes)
            .sum();
        return format!(
            " Selected {} ({})",
            count(app.pending.selected.len()),
            human_bytes(bytes)
        );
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
        View::Clean => format!(" Press {} to scan.", app.keymap.label('r')),
        _ => String::new(),
    }
}

fn explore_shortcuts(app: &App, pairs: &mut Vec<(&'static str, &'static str)>) {
    pairs.push(("Refresh", "r"));
    if !app.explore.inspector.visible() {
        pairs.push(("Go to", ":"));
        pairs.push(("Volume", "V"));
    }
    if app.explore.inspector.visible() {
        pairs.push(("Hide details", "i"));
        if !app.explore.entries.is_empty() {
            pairs.extend([("Copy", "y"), ("Reveal", "v")]);
            if app.explore.files_only {
                pairs.push(("Parent", "p"));
            }
        }
    } else {
        pairs.push(("Details", "i"));
    }
    pairs.extend([("Filter", "/"), ("Sort", "o")]);
    pairs.push((
        if app.explore.files_only {
            "Browse folders"
        } else {
            "Files only"
        },
        "f",
    ));
    if app
        .explore
        .entries
        .get(app.explore.cursor)
        .is_some_and(|entry| entry.is_dir && !app.explore.blocked)
    {
        pairs.push(("Open", "Enter"));
    }
    if !app.explore.files_only && app.explore.path.parent().is_some() {
        pairs.push(("Up", "Backspace"));
    }
}

fn available_shortcuts(app: &App) -> Vec<(&'static str, &'static str)> {
    let mut pairs = Vec::new();
    match (&app.modal, app.view) {
        (Some(Modal::Location { .. }), _) => pairs.extend([("Open", "Enter"), ("Cancel", "Esc")]),
        (Some(Modal::Help), _) => pairs.extend([("Find", "/"), ("Close", "Esc")]),
        (Some(Modal::HelpSearch(_)), _) => pairs.push(("Back", "Esc")),
        (Some(Modal::Confirm(_)), _) => pairs.extend([("Confirm", "y"), ("Cancel", "Esc")]),
        (Some(Modal::Filter(_) | Modal::ExploreFilter { .. }), _) => {
            pairs.extend([("Apply filter", "Enter"), ("Cancel", "Esc")]);
        }
        (Some(_), _) => pairs.push(("Close", "Esc")),
        (None, View::Clean) => {
            pairs.push(if app.scanning {
                ("Cancel scan", "Esc")
            } else if app.asking.is_some() {
                ("Cancel AI", "Esc")
            } else {
                ("Scan", "r")
            });
            if app.docker.is_some() {
                pairs.push(("Docker", "D"));
            }
            let group = app.current_group();
            let selectable = group.map_or_else(
                || app.current().is_some_and(|row| row.action != Action::Never),
                |group| {
                    group
                        .members
                        .iter()
                        .any(|&i| app.rows[i].action != Action::Never)
                },
            );
            if app.pane == Pane::Categories {
                pairs.push(("Items", "Tab"));
            } else if let Some(group) = group {
                let action = if app.expanded.contains(&group.id) {
                    "Hide items"
                } else {
                    "List items"
                };
                pairs.push((action, "Enter"));
                if selectable {
                    pairs.push(("Select all", "Space"));
                }
            } else {
                if matches!(app.visible().get(app.cursor), Some(ItemLine::Member(..))) {
                    pairs.push(("Hide items", "Enter"));
                }
                if selectable {
                    pairs.push(("Select", "Space"));
                }
            }
            if selectable || !app.selected.is_empty() {
                pairs.push(("Remove", "d"));
            }
            if app
                .visible_items()
                .any(|i| app.rows[i].action == Action::Auto)
            {
                pairs.push(("Select auto", "a"));
            }
            if !app.scanning
                && app.asking.is_none()
                && app
                    .visible_items()
                    .any(|i| app.rows[i].action != Action::Never)
            {
                pairs.push(("Ask AI", "s"));
            }
            pairs.extend([("Filter", "/"), ("Sort", "o")]);
            if app.pane == Pane::Items && app.current().is_some() {
                pairs.push(("Path", "i"));
            }
        }
        (None, View::Explore) => explore_shortcuts(app, &mut pairs),
        (None, View::Pending) => {
            pairs.push(("Filter", "/"));
            if app.pending.entries.get(app.pending.cursor).is_some() {
                pairs.extend([("Select", "Space"), ("Approve", "d"), ("Reject", "x")]);
            }
        }
        (None, View::History) => history_shortcuts(app, &mut pairs),
        (None, View::Duplicates) => duplicate_shortcuts(app, &mut pairs),
    }
    if app.modal.is_none() {
        pairs.extend([("Help", "?"), ("Quit", "q")]);
    }
    pairs
}

fn history_shortcuts(app: &App, pairs: &mut Vec<(&'static str, &'static str)>) {
    pairs.push(("Filter", "/"));
    if let Some(operation) = app.history.ops.get(app.history.cursor) {
        pairs.push(("Remove entry", "d"));
        if !app.history.restorable(operation).is_empty() {
            pairs.push(("Restore", "u"));
        }
    }
    if !app.history.ops.is_empty() {
        pairs.push(("Clear history", "D"));
    }
}

fn duplicate_shortcuts(app: &App, pairs: &mut Vec<(&'static str, &'static str)>) {
    if app.duplicates.progress().is_some() {
        pairs.push(("Cancel", "Esc"));
    } else {
        pairs.push(("Scan Explore folder", "r"));
        if app.duplicates.paths().next().is_some() {
            pairs.extend([
                ("Keep copy", "Space"),
                ("Export paths", "e"),
                ("Full path", "i"),
                ("Copy path", "y"),
                ("Reveal", "v"),
            ]);
        }
    }
}

fn render_duplicates(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let state = &app.duplicates;
    let block = Block::bordered().title(" Exact duplicates ");
    let body = block.inner(area);
    frame.render_widget(block, area);
    let root = state.root.as_ref().unwrap_or(&app.explore.path);
    let path = |path: &std::path::Path| sanitize_display(&app.session.env.display(path));
    let mut lines = vec![Line::from(path(root))];
    if let Some(message) = &state.message {
        lines.push(Line::from(sanitize_display(message)));
    } else if let Some(count) = state.progress() {
        lines.push(Line::from(format!(
            "Scanning… {count} files hashed. Esc cancels."
        )));
    } else if let Some(report) = &state.report {
        let coverage = if report.incomplete() {
            " · partial results"
        } else {
            ""
        };
        let count = report.groups.len();
        let label = if count == 1 { "group" } else { "groups" };
        lines.push(Line::from(format!("{count} {label}{coverage}")));
        lines.push(Line::from(format!(
            "{} files considered · {} read",
            report.considered,
            human_bytes(report.bytes_read)
        )));
        if report.incomplete() {
            lines.push(Line::from(format!(
                "{}. Choose a smaller folder in Explore and rescan.",
                report.limits().collect::<Vec<_>>().join(", ")
            )));
        }
        if let Some((group, selected, modified)) = state.paths().nth(state.cursor) {
            lines.push(Line::from(format!(
                "{} copies · {} each · {} extra allocated",
                group.paths.len(),
                human_bytes(group.logical_bytes),
                human_bytes(group.extra_allocated_bytes)
            )));
            lines.push(Line::from(
                "Shared blocks and hard links can reduce savings.",
            ));
            let modified = raccoon_core::time::format_utc(modified);
            lines.push(Line::from(format!("{modified}  {}", path(selected))));
            let available = usize::from(body.height).saturating_sub(lines.len());
            let start = state.cursor.saturating_sub(available.saturating_sub(1));
            for (index, (_, file, modified)) in
                state.paths().enumerate().skip(start).take(available)
            {
                let focused = index == state.cursor;
                let keep = if state.kept.contains(file) {
                    "[keep] "
                } else {
                    "       "
                };
                lines.push(Line::styled(
                    format!(
                        "{} {keep}{}  {}",
                        if focused { "›" } else { " " },
                        raccoon_core::time::format_utc(modified)
                            .chars()
                            .take(10)
                            .collect::<String>(),
                        tail(&path(file), usize::from(body.width).saturating_sub(21))
                    ),
                    if focused {
                        theme.highlight()
                    } else {
                        Style::default()
                    },
                ));
            }
        } else {
            lines.push(Line::from("No duplicate files found."));
        }
    } else {
        lines.push(Line::from(format!(
            "Press {} to scan this folder. Choose another folder in Explore.",
            app.keymap.label('r')
        )));
    }
    frame.render_widget(Paragraph::new(lines), body);
}

fn key_hints(app: &App, width: u16, theme: Theme) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    let mut used = 1;
    let divider = " │ ";
    let help_width = "Help ⟨?⟩".width();
    for (action, key) in available_shortcuts(app) {
        let key = if app.modal.is_none() {
            app.keymap.label_text(key)
        } else {
            key.to_owned()
        };
        let token = format!("⟨{key}⟩");
        let separator = if spans.len() == 1 { 0 } else { divider.width() };
        let required = separator + action.width() + 1 + token.width();
        let reserve = if matches!(action, "Help" | "Quit") {
            0
        } else {
            divider.width() + help_width
        };
        if used + required + reserve > usize::from(width) {
            continue;
        }
        if separator > 0 {
            spans.push(Span::styled(divider, theme.fg(Color::DarkGray)));
        }
        spans.push(Span::raw(format!("{action} ")));
        spans.push(Span::styled(token, theme.shortcut()));
        used += required;
    }
    Line::from(spans)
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
        .border_type(BorderType::Rounded)
        .title(Span::styled(
            title,
            if focused {
                theme.border(true)
            } else {
                Style::new()
            },
        ))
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

const CURSOR_WIDTH: u16 = 2;

fn row_style(theme: Theme, focused: bool) -> Style {
    if focused {
        theme.highlight()
    } else {
        Theme::dim_highlight()
    }
}

fn cursor_symbol(theme: Theme, focused: bool) -> Span<'static> {
    if focused {
        Span::styled("› ", theme.border(true))
    } else {
        Span::raw("  ")
    }
}

fn category_name(category: raccoon_core::Category) -> String {
    if category == raccoon_core::Category::Logs {
        "logs & crashes".to_owned()
    } else {
        serde_name(&category).replace('-', " ")
    }
}

fn category_width(app: &App, wide: bool) -> u16 {
    let (base, maximum) = if wide { (26, 36) } else { (24, 32) };
    let length = app
        .categories()
        .iter()
        .filter_map(|entry| entry.category)
        .filter(|category| {
            category.is_personal()
                || category.is_managed()
                || *category == raccoon_core::Category::GameCaches
        })
        .map(|category| category_name(category).width() + 15)
        .max()
        .unwrap_or(0);
    u16::try_from(length)
        .unwrap_or(maximum)
        .clamp(base, maximum)
}

fn render_clean(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    if app.hidden_details.contains(&View::Clean) {
        let [categories, items] = Layout::horizontal([
            Constraint::Length(category_width(app, false)),
            Constraint::Min(30),
        ])
        .areas(area);
        render_categories(frame, categories, app, theme);
        render_items(frame, items, app, theme);
        return;
    }
    let wide = area.width >= 120;
    let (left, middle, details) = if wide {
        let [l, m, d] = Layout::horizontal([
            Constraint::Length(category_width(app, true)),
            Constraint::Min(40),
            Constraint::Length(44),
        ])
        .areas(area);
        (l, m, d)
    } else {
        let extra_path_rows = app.current().map_or(0, |row| {
            let width = usize::from(area.width.saturating_sub(2)).max(1);
            app.show(&row.item.path).width().saturating_sub(1) / width
        });
        let details_height = (area.height / 3)
            .clamp(7, 12)
            .saturating_add(u16::try_from(extra_path_rows).unwrap_or(u16::MAX))
            .min(area.height.saturating_sub(6));
        let [top, d] =
            Layout::vertical([Constraint::Min(6), Constraint::Length(details_height)]).areas(area);
        let [l, m] = Layout::horizontal([
            Constraint::Length(category_width(app, false)),
            Constraint::Min(30),
        ])
        .areas(top);
        (l, m, d)
    };
    render_categories(frame, left, app, theme);
    render_items(frame, middle, app, theme);
    render_details(frame, details, app, theme, !wide);
}

fn render_categories(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let focused = app.pane == Pane::Categories;
    let name_width =
        usize::from(area.width.saturating_sub(CURSOR_WIDTH)).saturating_sub(2 + 10 + 1);
    let rows: Vec<TableRow> = app
        .categories()
        .iter()
        .map(|c| {
            let name = c.category.map_or_else(|| "All".to_owned(), category_name);
            TableRow::new(vec![
                Cell::from(head(&name, name_width)),
                right(human_bytes(c.bytes)),
            ])
        })
        .collect();
    let table = Table::new(rows, [Constraint::Min(8), Constraint::Length(10)])
        .block(block("Categories", focused, theme))
        .row_highlight_style(row_style(theme, focused))
        .highlight_spacing(HighlightSpacing::Always)
        .highlight_symbol(cursor_symbol(theme, focused));
    let mut state = TableState::default().with_selected(Some(app.category_index()));
    frame.render_stateful_widget(table, area, &mut state);
}

/// What the item pane says instead of a table, if there is nothing to list.
fn empty_items_text(app: &App) -> Option<String> {
    if !app.scanned {
        Some(if app.scanning {
            "Scanning…".to_owned()
        } else {
            format!("Press {} to scan.", app.keymap.label('r'))
        })
    } else if !app.visible().is_empty() {
        None
    } else if app.filter.is_empty() {
        Some("Nothing to clean here.".to_owned())
    } else {
        Some(format!(
            "No items match the filter. Press {} to change it or Esc to clear it.",
            app.keymap.label('/')
        ))
    }
}

fn render_items(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let focused = app.pane == Pane::Items;
    let visible = app.visible();
    let shown = app.visible_items().count();
    let title = match (app.advised_by, app.ai_experimental) {
        (Some(by), true) => format!("Items ({shown}) · AI: {by}, experimental"),
        (Some(by), false) => format!("Items ({shown}) · AI: {by}"),
        (None, _) => format!("Items ({shown})"),
    };
    if let Some(text) = empty_items_text(app) {
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: true })
                .block(block(&title, focused, theme)),
            area,
        );
        return;
    }
    // The AI column appears once the model has answered: a word when there
    // is room, a single letter (c/k/r) on narrow terminals so paths keep at
    // least ~20 columns.
    let ai = app.advised_by.is_some();
    let ai_letter = area.width < 90;
    // Column widths plus one gap per extra column, plus the borders.
    let (ai_width, gaps) = match (ai, ai_letter) {
        (false, _) => (0, 4),
        (true, true) => (2, 5),
        (true, false) => (7, 5),
    };
    // Narrow terminals get short risk labels (the details pane spells them
    // out) so paths stay readable.
    let risk_width = if ai_letter { 6 } else { 14 };
    let path_width = usize::from(area.width.saturating_sub(CURSOR_WIDTH))
        .saturating_sub(3 + 10 + risk_width + 6 + ai_width + gaps + 2);
    let cols = Columns {
        ai,
        ai_letter,
        path_width,
    };
    let rows: Vec<TableRow> = visible
        .iter()
        .map(|line| match *line {
            ItemLine::Group(g) => group_row(app, &app.groups()[g], theme, cols),
            ItemLine::Item(i) => item_row(app, i, false, theme, cols),
            ItemLine::Member(i, _) => item_row(app, i, true, theme, cols),
        })
        .collect();
    let mut header = vec![
        Cell::from(""),
        right("SIZE".to_owned()),
        Cell::from("RISK"),
        Cell::from("ACTION"),
    ];
    let mut widths = vec![
        Constraint::Length(3),
        Constraint::Length(10),
        Constraint::Length(u16::try_from(risk_width).unwrap_or(14)),
        Constraint::Length(6),
    ];
    if ai {
        header.push(Cell::from("AI"));
        widths.push(Constraint::Length(if ai_letter { 2 } else { 7 }));
    }
    header.push(Cell::from("PATH"));
    widths.push(Constraint::Min(10));
    let header = bold_header(header);
    let table = Table::new(rows, widths)
        .header(header)
        .block(block(&title, focused, theme))
        .row_highlight_style(row_style(theme, focused))
        .highlight_spacing(HighlightSpacing::Always)
        .highlight_symbol(cursor_symbol(theme, focused));
    let mut state = TableState::default().with_selected(Some(app.cursor));
    frame.render_stateful_widget(table, area, &mut state);
}

/// Column layout of the item pane.
#[derive(Clone, Copy)]
struct Columns {
    ai: bool,
    ai_letter: bool,
    path_width: usize,
}

impl Columns {
    const fn risk(self, risk: Risk) -> &'static str {
        if self.ai_letter {
            short_risk(risk)
        } else {
            risk.as_str()
        }
    }
}

/// An item's line; a group member is indented under its group.
fn item_row(app: &App, i: usize, member: bool, theme: Theme, cols: Columns) -> TableRow<'static> {
    let row = &app.rows[i];
    let mark = if row.action == Action::Never {
        " - "
    } else if app.selected.contains(&row.item.id) {
        "[x]"
    } else {
        "[ ]"
    };
    let mut cells = vec![
        Cell::from(mark),
        right(human_bytes(row.item.bytes)),
        Cell::from(Span::styled(
            cols.risk(row.item.risk),
            theme.risk(row.item.risk),
        )),
        Cell::from(Span::styled(
            serde_name(&row.action),
            theme.action(row.action),
        )),
    ];
    if cols.ai {
        let verdict = match app.suggestions.get(&row.item.id) {
            Some(s) if cols.ai_letter => serde_name(&s.verdict)[..1].to_owned(),
            Some(s) => serde_name(&s.verdict),
            None if app.unanswered.contains(&row.item.id) => "-".to_owned(),
            None => String::new(),
        };
        cells.push(Cell::from(verdict));
    }
    let path = app.show(&row.item.path);
    cells.push(Cell::from(if member {
        format!("  {}", tail(&path, cols.path_width.saturating_sub(2)))
    } else {
        tail(&path, cols.path_width)
    }));
    TableRow::new(cells)
}

/// A group's line: a summary of its visible members.
fn group_row(app: &App, group: &GroupRow, theme: Theme, cols: Columns) -> TableRow<'static> {
    let path_width = cols.path_width;
    let members: Vec<&crate::app::Row> = group.members.iter().map(|&i| &app.rows[i]).collect();
    let ids = app.selectable(group);
    let chosen = ids.iter().filter(|id| app.selected.contains(*id)).count();
    let mark = if ids.is_empty() {
        " - "
    } else if chosen == ids.len() {
        "[x]"
    } else if chosen > 0 {
        "[~]"
    } else {
        "[ ]"
    };
    let first = members[0];
    let action = uniform_action(&members).map_or_else(
        || Span::raw("mixed"),
        |a| Span::styled(serde_name(&a), theme.action(a)),
    );
    let mut cells = vec![
        Cell::from(mark),
        right(human_bytes(members.iter().map(|r| r.item.bytes).sum())),
        Cell::from(Span::styled(
            cols.risk(first.item.risk),
            theme.risk(first.item.risk),
        )),
        Cell::from(action),
    ];
    if cols.ai {
        cells.push(Cell::from(""));
    }
    let arrow = if app.expanded.contains(&group.id) {
        "▾"
    } else {
        "▸"
    };
    // The folder name and count say what it is; the project may be cut.
    // Narrow panes drop the folder name so the project stays readable (the
    // details pane names both).
    let label = if path_width < 40 {
        format!("{arrow} ×{} ", members.len())
    } else {
        format!(
            "{arrow} {} ×{} · ",
            dir_name(&first.item.path),
            members.len()
        )
    };
    let root = tail(
        &app.show(&group.root),
        path_width.saturating_sub(label.width()),
    );
    cells.push(Cell::from(head(&format!("{label}{root}"), path_width)));
    TableRow::new(cells).style(Style::new().add_modifier(Modifier::BOLD))
}

/// The members' action when they all agree.
fn uniform_action(members: &[&crate::app::Row]) -> Option<Action> {
    let first = members.first()?.action;
    members.iter().all(|r| r.action == first).then_some(first)
}

fn dir_name(path: &std::path::Path) -> String {
    sanitize_display(
        &path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default(),
    )
}

fn group_details(app: &App, group: &GroupRow, theme: Theme) -> Vec<Line<'static>> {
    let members: Vec<&crate::app::Row> = group.members.iter().map(|&i| &app.rows[i]).collect();
    let first = &members[0].item;
    let bytes: u64 = members.iter().map(|r| r.item.bytes).sum();
    let files: u64 = members.iter().map(|r| r.item.files).sum();
    let newest = members
        .iter()
        .map(|r| r.item.newest_mtime)
        .max()
        .unwrap_or(0);
    let mut actions: Vec<Span> = vec![Span::raw("Action: ")];
    if let Some(a) = uniform_action(&members) {
        actions.push(Span::styled(serde_name(&a), theme.action(a)));
        actions.push(Span::raw(format!(" · all {}", members.len())));
    } else {
        for a in [Action::Auto, Action::Ask, Action::Never] {
            let k = members.iter().filter(|r| r.action == a).count();
            if k > 0 {
                if actions.len() > 1 {
                    actions.push(Span::raw(" · "));
                }
                actions.push(Span::styled(
                    format!("{} {k}", serde_name(&a)),
                    theme.action(a),
                ));
            }
        }
    }
    let rule = app.session.catalog.get(&first.rule_id);
    vec![
        Line::from(format!(
            "{}/…/{} ({})",
            app.show(&group.root),
            dir_name(&first.path),
            count(members.len())
        )),
        Line::from(actions),
        Line::from(format!(
            "{} · {} · newest {}",
            human_bytes(bytes),
            count_word(usize::try_from(files).unwrap_or(usize::MAX), "file"),
            age_text(app.now, newest)
        )),
        Line::from(vec![
            Span::raw("Risk: "),
            Span::styled(first.risk.as_str(), theme.risk(first.risk)),
            Span::raw(format!(
                " · {}",
                rule.map_or(first.rule_id.clone(), |r| sanitize_display(&r.description))
            )),
        ]),
        Line::from("Each item is checked and removed on its own."),
    ]
}

/// Six-column risk labels for narrow terminals.
const fn short_risk(risk: Risk) -> &'static str {
    match risk {
        Risk::Regenerable => "regen",
        Risk::Redownloadable => "redown",
        Risk::Review => "review",
        Risk::Protected => "prot",
    }
}

fn age_text(now: i64, mtime: i64) -> String {
    match (now - mtime).max(0) / 86_400 {
        0 => "changed today".to_owned(),
        1 => "changed 1 day ago".to_owned(),
        n => format!("changed {n} days ago"),
    }
}

fn action_summary(
    row: &crate::app::Row,
    source: Option<raccoon_core::policy::Source>,
    theme: Theme,
    width: usize,
    narrow: bool,
) -> Vec<Line<'static>> {
    let reason = sanitize_display(&row.reason);
    let mut summary = vec![
        Span::raw("Action: "),
        Span::styled(serde_name(&row.action), theme.action(row.action)),
    ];
    if let Some(source) = source {
        summary.push(Span::raw(format!(
            " · {}",
            source.as_str().replace('_', " ")
        )));
    }
    let used: usize = summary.iter().map(Span::width).sum();
    let inline = format!(" · {reason}");
    if !narrow && source.is_some() && used + inline.width() > width {
        return vec![Line::from(summary), Line::from(head(&reason, width))];
    }
    summary.push(Span::raw(if narrow {
        head(&inline, width.saturating_sub(used))
    } else {
        inline
    }));
    vec![Line::from(summary)]
}

fn removal_effect(app: &App, item: &raccoon_core::scan::Item, action: Action) -> String {
    if action == Action::Never {
        "kept (read-only or protected)".to_owned()
    } else {
        let mode = match app.session.config.remove_mode_for(item) {
            RemoveMode::Delete => "deleted permanently",
            RemoveMode::Trash => "moved to Trash",
        };
        format!("would be {mode}")
    }
}

fn render_details(frame: &mut Frame, area: Rect, app: &App, theme: Theme, narrow: bool) {
    if let Some(group) = app.current_group() {
        frame.render_widget(
            Paragraph::new(group_details(app, group, theme))
                .wrap(Wrap { trim: false })
                .block(block("Details", false, theme)),
            area,
        );
        return;
    }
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
    let effect = removal_effect(app, item, row.action);
    let details_block = block("Details", false, theme);
    let width = usize::from(details_block.inner(area).width);
    // The selected trace can be newer than the action cached in the list.
    let trace = app
        .current_decision()
        .filter(|d| d.trace.len() > 1 && d.action == row.action && d.reason() == row.reason);
    let source = trace.and_then(|d| d.trace.last()).map(|step| step.source);
    let mut lines = action_summary(row, source, theme, width, narrow);
    lines.push(Line::from(app.show(&item.path)));
    // Right under the decision it advises on, one line on narrow layouts so
    // it never pushes the facts out of view.
    if let Some(by) = app.advised_by {
        let text = match app.suggestions.get(&item.id) {
            Some(s) => format!(
                "AI ({by}{}): {}{} · {}",
                if app.ai_experimental {
                    ", experimental"
                } else {
                    ", advice only"
                },
                serde_name(&s.verdict),
                s.confidence
                    .map_or_else(String::new, |c| format!(" {:.0}%", c * 100.0)),
                sanitize_display(&s.reason)
            ),
            None if app.unanswered.contains(&item.id) => {
                format!("AI ({by}): no answer for this item")
            }
            None => format!("AI ({by}): not asked about this item"),
        };
        // The narrow layout's short details pane gets one line; the tall
        // side pane of the wide layout wraps the whole reason.
        let text = if narrow {
            head(&text, usize::from(area.width).saturating_sub(2))
        } else {
            text
        };
        lines.push(Line::from(text).style(Style::new().add_modifier(Modifier::ITALIC)));
    }
    lines.extend([
        Line::from(format!(
            "{} · {} · {} · {effect}",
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
    ]);
    if let Some(git) = &item.git {
        lines.push(Line::from(match git {
            GitStatus::Untracked => "Git: nothing tracked".to_owned(),
            GitStatus::Tracked => "Git: contains tracked files".to_owned(),
            GitStatus::Unknown { reason } => format!("Git: unknown ({})", sanitize_display(reason)),
        }));
    }
    // A one-step trace only repeats the Action line.
    if let Some(decision) = trace {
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
            .block(details_block),
        area,
    );
}

fn render_explore(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let area = if app.explore.inspector.visible() {
        let [list, details] = if area.width >= 120 {
            Layout::horizontal([Constraint::Min(55), Constraint::Length(46)]).areas(area)
        } else {
            Layout::vertical([Constraint::Min(6), Constraint::Length(8)]).areas(area)
        };
        render_explore_inspector(frame, details, app, theme);
        list
    } else {
        area
    };
    let ex = &app.explore;
    let total: u64 = ex.entries.iter().map(|e| e.bytes).sum();
    let suffix = if ex.files_only {
        " · largest files · read-only".to_owned()
    } else {
        format!(" · {} · read-only", human_bytes(total))
    };
    let room = usize::from(area.width).saturating_sub(suffix.width() + 8);
    let title = format!("{}{suffix}", tail(&app.show(&ex.path), room));
    if ex.loading() || ex.entries.is_empty() {
        let text = if ex.loading() {
            if ex.refreshing() {
                "Refreshing…"
            } else if ex.files_only {
                "Searching files…"
            } else {
                "Measuring…"
            }
            .to_owned()
        } else if let Some(e) = &ex.error {
            format!("Cannot read this directory: {}", sanitize_display(e))
        } else if !ex.filter.text.trim().is_empty() {
            "No entries match the filter.".to_owned()
        } else if ex.files_only {
            "No regular files found.".to_owned()
        } else {
            "Empty directory.".to_owned()
        };
        frame.render_widget(Paragraph::new(text).block(block(&title, true, theme)), area);
        return;
    }
    let name_width =
        usize::from(area.width.saturating_sub(CURSOR_WIDTH)).saturating_sub(10 + 9 + 2 + 2);
    let rows: Vec<TableRow> = ex
        .entries
        .iter()
        .map(|e| {
            let name = if ex.files_only {
                let path = e.path.strip_prefix(&ex.path).unwrap_or(&e.path);
                tail(&sanitize_display(&path.to_string_lossy()), name_width)
            } else {
                e.path
                    .file_name()
                    .map_or_else(String::new, |n| sanitize_display(&n.to_string_lossy()))
            };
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
    .row_highlight_style(theme.highlight())
    .highlight_spacing(HighlightSpacing::Always)
    .highlight_symbol(cursor_symbol(theme, true));
    let mut state = TableState::default()
        .with_selected(Some(ex.cursor))
        .with_offset(ex.viewport.get());
    frame.render_stateful_widget(table, area, &mut state);
    ex.viewport.set(state.offset());
}

fn render_explore_inspector(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let state = &app.explore;
    let panel = block("Details", false, theme);
    let Some(entry) = state.entries.get(state.cursor) else {
        frame.render_widget(
            Paragraph::new("Select an entry to inspect it.").block(panel),
            area,
        );
        return;
    };
    let mut lines = vec![
        Line::from(format!("Allocated: {}", human_bytes(entry.bytes))),
        Line::from(format!(
            "Modified: {}",
            raccoon_core::time::format_utc(entry.newest_mtime)
        )),
    ];
    if entry.is_dir {
        lines.push(Line::from(format!("Files: {}", entry.files)));
    } else {
        let logical = match &state.logical_size {
            Some((path, Some(size))) if path == &entry.path => human_bytes(*size),
            Some((path, None)) if path == &entry.path => "unavailable".to_owned(),
            _ => "measuring…".to_owned(),
        };
        lines.push(Line::from(format!("Logical: {logical}")));
    }
    lines.push(Line::from(sanitize_display(&entry.path.to_string_lossy())));
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(panel),
        area,
    );
}

fn split_list_details(area: Rect) -> (Rect, Rect) {
    let [list, details] = Layout::vertical([Constraint::Min(5), Constraint::Length(7)]).areas(area);
    (list, details)
}

fn render_pending(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let p = &app.pending;
    let visible = p.visible();
    let title = if p.filter.is_empty() {
        format!("Waiting for your approval ({})", p.entries.len())
    } else {
        format!("Pending ({} of {})", visible.len(), p.entries.len())
    };
    if visible.is_empty() {
        let text = if p.filter.is_empty() {
            "No items are waiting for approval. Agents queue items here when your policy says ask."
        } else {
            "No pending items match. Press Esc to clear the filter."
        };
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: true })
                .block(block(&title, true, theme)),
            area,
        );
        return;
    }
    let (list, details) = if app.hidden_details.contains(&View::Pending) {
        (area, Rect::default())
    } else {
        split_list_details(area)
    };
    let path_width = usize::from(list.width.saturating_sub(CURSOR_WIDTH))
        .saturating_sub(3 + 10 + 14 + 16 + 4 + 2);
    let rows: Vec<TableRow> = visible
        .iter()
        .map(|&index| {
            let e = &p.entries[index];
            let present = p.present.get(index).copied().unwrap_or(false);
            let mark = if p.selected.contains(&e.item.id) {
                "[x]"
            } else {
                "[ ]"
            };
            let gone = if present { "" } else { " (gone)" };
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
    .row_highlight_style(theme.highlight())
    .highlight_spacing(HighlightSpacing::Always)
    .highlight_symbol(cursor_symbol(theme, true));
    let mut state =
        TableState::default().with_selected(visible.iter().position(|&index| index == p.cursor));
    frame.render_stateful_widget(table, list, &mut state);
    if details.is_empty() {
        return;
    }

    let lines = p.entries.get(p.cursor).map_or_else(Vec::new, |e| {
        let mode = match app.session.config.remove_mode_for(&e.item) {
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

fn history_column_widths(inner_width: u16, spacing: u16) -> (u16, u16, u16, u16, u16) {
    let (when, freed) = (20, 10);
    let (wide_id, wide_actor) = (20, 16);
    let min_wide_outcomes = 24;
    let (id, actor) =
        if inner_width < wide_id + when + wide_actor + freed + 4 * spacing + min_wide_outcomes {
            (12, 10)
        } else {
            (wide_id, wide_actor)
        };
    let outcomes = inner_width.saturating_sub(id + when + actor + freed + 4 * spacing);
    (id, when, actor, freed, outcomes)
}

fn render_history(frame: &mut Frame, area: Rect, app: &App, theme: Theme) {
    let h = &app.history;
    let visible = h.visible();
    let title = if h.filter.is_empty() {
        "History".to_owned()
    } else {
        format!("History ({} of {})", visible.len(), h.ops.len())
    };
    if visible.is_empty() {
        let text = if h.filter.is_empty() {
            "No cleanup history yet."
        } else {
            "No operations match. Press Esc to clear the filter."
        };
        frame.render_widget(Paragraph::new(text).block(block(&title, true, theme)), area);
        return;
    }
    let (list, details) = if app.hidden_details.contains(&View::History) {
        (area, Rect::default())
    } else {
        split_list_details(area)
    };
    let table_block = block(&title, true, theme);
    let spacing = 1;
    let (id, when, actor, freed, outcomes) = history_column_widths(
        table_block.inner(list).width.saturating_sub(CURSOR_WIDTH),
        spacing,
    );
    let rows: Vec<TableRow> = visible
        .iter()
        .map(|&index| {
            let op = &h.ops[index];
            let timestamp = raccoon_core::time::format_utc(op.at);
            TableRow::new(vec![
                Cell::from(head(&sanitize_display(&op.op_id), usize::from(id))),
                Cell::from(head(&timestamp, usize::from(when))),
                Cell::from(head(
                    &sanitize_display(&op.actor.to_string()),
                    usize::from(actor),
                )),
                right(head(&human_bytes(op.freed_bytes), usize::from(freed))),
                Cell::from(head(&outcome_summary(&op.counts), usize::from(outcomes))),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(id),
            Constraint::Length(when),
            Constraint::Length(actor),
            Constraint::Length(freed),
            Constraint::Length(outcomes),
        ],
    )
    .header(bold_header(vec![
        Cell::from("OPERATION"),
        Cell::from("WHEN (UTC)"),
        Cell::from("ACTOR"),
        right("PROCESSED".to_owned()),
        Cell::from("OUTCOMES"),
    ]))
    .column_spacing(spacing)
    .block(table_block)
    .row_highlight_style(theme.highlight())
    .highlight_spacing(HighlightSpacing::Always)
    .highlight_symbol(cursor_symbol(theme, true));
    let mut state =
        TableState::default().with_selected(visible.iter().position(|&index| index == h.cursor));
    frame.render_stateful_widget(table, list, &mut state);
    if details.is_empty() {
        return;
    }

    render_history_details(frame, details, app, theme);
}

fn render_history_details(frame: &mut Frame, details: Rect, app: &App, theme: Theme) {
    let h = &app.history;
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
    (
        "i y v p",
        "Explore: details, copy path, reveal, file's parent",
    ),
    ("1-5  q", "switch view / quit"),
    ("j/k ↑/↓", "move; g/G top/bottom; PgUp/PgDn page"),
    ("h/l tab", "focus categories / items"),
    (
        "space a A",
        "select an item or group / every auto item / clear",
    ),
    ("enter", "list or hide the items of a group (▸)"),
    ("d", "remove the selection (or the highlighted item)"),
    ("y", "confirm in a dialog; any other key cancels"),
    (
        "/  Esc",
        "filter by path / clear the filter (Esc also cancels)",
    ),
    ("o  r", "sort / scan, refresh Explore, or find Duplicates"),
    ("s", "ask the AI for advice (never removes anything)"),
    (
        "f",
        "Explore: toggle the largest regular files in this subtree",
    ),
    (
        "x u d D",
        "Pending: reject · History: restore, remove entry, clear all",
    ),
];

const GLOSSARY: &[&str] = &[
    "Risk: regenerable rebuilds itself; redownloadable needs a fetch or",
    "rebuild; review may hold your data. Action: auto is removed without",
    "asking, ask needs you, never is kept. ≈ sizes are estimates.",
    "Narrow lists: regen/redown/review; AI c/k/r = clean/keep/review.",
    "Groups (▸): [~] some items selected; mixed = their actions differ.",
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

fn help_search(query: &str, width: usize, keymap: &crate::keymap::Keymap) -> Vec<Line<'static>> {
    let folded = query.to_lowercase();
    let mut lines = vec![Line::from(tail(
        &format!("{}▏", sanitize_display(query)),
        width,
    ))];
    lines.extend(
        HELP.iter()
            .chain(&[
                ("0", "Home: disk space and review overview"),
                ("p K z", "Clean: local preview, Keep, Snooze 30 days"),
                ("d", "Duplicates: review copies after choosing a keeper"),
                ("Shift ↑/↓", "Extend visible selection in Clean and Pending"),
                ("S I", "Review selection; toggle details"),
                ("V", "Explore: volume usage"),
                (": P", "Explore: jump to a folder, toggle pin"),
            ])
            .map(|(key, action)| format!("{:<10} {action}", keymap.label_text(key)))
            .chain(GLOSSARY.iter().map(|line| (*line).to_owned()))
            .filter(|text| text.to_lowercase().contains(&folded))
            .map(|text| Line::from(head(&text, width))),
    );
    if lines.len() == 1 {
        lines.push(Line::from("No shortcuts or legend entries match."));
    }
    lines
}

fn location_lines(
    text: &str,
    choices: &[(bool, std::path::PathBuf)],
    cursor: usize,
    inner: usize,
    max_body: usize,
) -> Vec<Line<'static>> {
    let mut lines = vec![
        Line::from(tail(&format!("{}▏", sanitize_display(text)), inner)),
        Line::from("Type a path or pick a folder. P toggles pins in Explore."),
    ];
    let capacity = max_body.saturating_sub(lines.len()).max(1);
    let start = cursor.saturating_sub(capacity - 1);
    for (index, (pinned, path)) in choices.iter().enumerate().skip(start).take(capacity) {
        let marker = if index == cursor { "›" } else { " " };
        let label = if *pinned { "Pinned" } else { "Recent" };
        let path = tail(
            &sanitize_display(&path.to_string_lossy()),
            inner.saturating_sub(10),
        );
        lines.push(Line::from(format!("{marker} {label}  {path}")));
    }
    lines
}

pub(crate) fn full_path_rows(path: &std::path::Path) -> Vec<String> {
    let path = sanitize_display(&path.to_string_lossy());
    let mut rows = vec![String::new()];
    let mut used = 0;
    for ch in path.chars() {
        let width = ch.width().unwrap_or_default();
        if used + width > 74 {
            rows.push(String::new());
            used = 0;
        }
        rows.last_mut().expect("one path row").push(ch);
        used += width;
    }
    rows
}

fn modal_content<'a>(
    modal: &'a Modal,
    inner: usize,
    max_body: usize,
    keymap: &crate::keymap::Keymap,
) -> (String, Vec<Line<'a>>, &'static str) {
    match modal {
        Modal::FullPath { path, offset } => {
            let rows = full_path_rows(path);
            (
                "Full path".to_owned(),
                rows.into_iter()
                    .skip(*offset)
                    .take(max_body)
                    .map(Line::from)
                    .collect(),
                "↑/↓ scroll · Home/End · y copy full path · Esc close",
            )
        }
        Modal::Location {
            text,
            choices,
            cursor,
        } => (
            "Go to folder".to_owned(),
            location_lines(text, choices, *cursor, inner, max_body),
            "enter to open, esc to cancel",
        ),
        Modal::Help => (
            "Keys".to_owned(),
            HELP.iter()
                .map(|(k, v)| Line::from(head(&format!("{:<10} {v}", keymap.label_text(k)), inner)))
                .chain(GLOSSARY.iter().map(|l| Line::from(head(l, inner))))
                .collect(),
            "/ to search, esc to close",
        ),
        Modal::HelpSearch(query) => (
            "Search keys".to_owned(),
            help_search(query, inner, keymap),
            "esc to return to all shortcuts",
        ),
        Modal::ExploreFilter { text, error, .. } => (
            "Filter Explore".to_owned(),
            vec![
                Line::from(tail(&format!("{}▏", sanitize_display(text)), inner)),
                Line::from(
                    error
                        .as_deref()
                        .unwrap_or("Path terms · min:100 (MiB) · older:30d · ext:zip"),
                ),
                Line::from("kind:screenshots · kind:screen-recordings"),
                Line::from("kind:old-downloads · kind:recent-downloads (30 days)"),
            ],
            "enter to apply, esc to cancel",
        ),
        Modal::Filter(text) => (
            "Filter list".to_owned(),
            vec![
                Line::from(tail(&format!("{}▏", sanitize_display(text)), inner)),
                Line::from("Clean: min:100 · older:30d · ext:zip"),
                Line::from("kind:screenshots · kind:screen-recordings"),
                Line::from("kind:old-downloads · kind:recent-downloads (30 days)"),
            ],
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
    }
}

fn render_modal(frame: &mut Frame, modal: &Modal, theme: Theme, keymap: &crate::keymap::Keymap) {
    let area = frame.area();
    // Nearly full width on small terminals, three quarters on large ones.
    let width = if area.width <= 100 {
        area.width.saturating_sub(4)
    } else {
        (area.width * 3 / 4).clamp(96, 120)
    };
    let inner = usize::from(width).saturating_sub(2);
    let max_body = usize::from(area.height.saturating_sub(2 + 2 + 2));
    let (title, mut lines, footer) = modal_content(modal, inner, max_body, keymap);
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
    let danger = matches!(modal, Modal::Confirm(c) if c.destructive());
    let border = if danger && theme.color {
        theme.fg(Color::Red).add_modifier(Modifier::BOLD)
    } else {
        theme.border(true)
    };
    let block = Block::new()
        .style(theme.base())
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .title(Span::styled(
            format!(" {} ", head(&title, inner.saturating_sub(2))),
            border,
        ))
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
