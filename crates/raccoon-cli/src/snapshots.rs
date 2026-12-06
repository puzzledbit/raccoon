use std::path::Path;

use anyhow::Context;
use raccoon_core::snapshot::Snapshot;
use raccoon_core::time::format_utc;
use raccoon_core::util::{human_bytes, now, sanitize_display};

use crate::{Exit, args::SnapshotAction, commands::Ctx, output::Table};

pub fn run(ctx: &Ctx, action: SnapshotAction) -> anyhow::Result<Exit> {
    match action {
        SnapshotAction::Save {
            path,
            output,
            depth,
        } => {
            let root = path
                .as_deref()
                .map_or_else(|| Ok(ctx.env().home.clone()), |path| ctx.resolve(path))?;
            let snapshot = Snapshot::capture(&root, depth, now())?;
            snapshot
                .save(&output)
                .with_context(|| format!("cannot save {}", show(&output)))?;
            println!("Saved {} rows to {}.", snapshot.rows.len(), show(&output));
            Ok(report_coverage(&snapshot))
        }
        SnapshotAction::Show { file } => {
            let snapshot = read(&file)?;
            println!(
                "{} · {} · depth {}",
                show(&snapshot.root),
                format_utc(snapshot.captured_at),
                snapshot.depth
            );
            let mut table = Table::new(&["SIZE", "PATH"]).right_align(&[0]);
            for row in &snapshot.rows {
                let kind = if row.directory { "/" } else { "" };
                let boundary = if row.boundary {
                    " (filesystem boundary)"
                } else {
                    ""
                };
                table.row([
                    human_bytes(row.bytes),
                    format!("{}{kind}{boundary}", show(&row.path)),
                ]);
            }
            table.print();
            print_overlap(snapshot.depth);
            Ok(report_coverage(&snapshot))
        }
        SnapshotAction::Diff { before, after } => {
            let before = read(&before)?;
            let after = read(&after)?;
            let changes = before.diff(&after)?;
            if changes.is_empty() {
                println!("No measured changes.");
                return Ok(Exit::Ok);
            }
            let mut table = Table::new(&["CHANGE", "BEFORE", "AFTER", "STATUS", "PATH"])
                .right_align(&[0, 1, 2]);
            for change in changes {
                let amount =
                    human_bytes(u64::try_from(change.delta().unsigned_abs()).unwrap_or(u64::MAX));
                let sign = match change.delta().cmp(&0) {
                    std::cmp::Ordering::Less => "−",
                    std::cmp::Ordering::Greater => "+",
                    std::cmp::Ordering::Equal => "",
                };
                let status = match (change.before, change.after) {
                    (None, _) => "added",
                    (_, None) => "removed",
                    _ if change.delta() == 0 => "changed",
                    _ if change.delta() < 0 => "shrank",
                    _ => "grew",
                };
                let size = |bytes: Option<u64>| bytes.map_or_else(|| "—".to_owned(), human_bytes);
                table.row([
                    format!("{sign}{amount}"),
                    size(change.before),
                    size(change.after),
                    status.to_owned(),
                    show(&change.path),
                ]);
            }
            table.print();
            print_overlap(before.depth);
            Ok(Exit::Ok)
        }
    }
}

fn read(path: &Path) -> anyhow::Result<Snapshot> {
    Snapshot::read(path).with_context(|| format!("cannot read {}", show(path)))
}

fn report_coverage(snapshot: &Snapshot) -> Exit {
    if snapshot.incomplete {
        println!(
            "Incomplete snapshot. Some entries were unavailable or a capture limit was reached."
        );
        Exit::Partial
    } else {
        Exit::Ok
    }
}

fn print_overlap(depth: u8) {
    if depth > 1 {
        println!("Directory sizes include their children. Rows can overlap.");
    }
}

fn show(path: &Path) -> String {
    sanitize_display(&path.to_string_lossy())
}
