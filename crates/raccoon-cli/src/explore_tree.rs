//! Text-only recursive Explore output.

use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::AtomicBool;

use anyhow::Context;
use raccoon_core::explore::{self, Listing};
use raccoon_core::util::{human_bytes, sanitize_display};

use crate::{Exit, output::Table};

const MAX_DESCENDANTS: usize = 64;
const MAX_ROWS: usize = 1_000;

struct Tree {
    table: Table,
    remaining_dirs: usize,
    remaining_rows: usize,
    limit: usize,
    cancel: AtomicBool,
    partial: bool,
    capped_dirs: bool,
    capped_rows: bool,
}

pub fn print(
    root: &Path,
    depth: u8,
    limit: usize,
    show: impl Fn(&Path) -> String,
) -> anyhow::Result<Exit> {
    let mut tree = Tree {
        table: Table::new(&["SIZE", "FILES", "PATH"]).right_align(&[0, 1]),
        remaining_dirs: MAX_DESCENDANTS,
        remaining_rows: MAX_ROWS,
        limit,
        cancel: AtomicBool::new(false),
        partial: false,
        capped_dirs: false,
        capped_rows: false,
    };
    let listing = explore::tree_listing(root, None, &tree.cancel)
        .with_context(|| format!("cannot read {}", show(root)))?;
    tree.add(&listing, 1, depth, &show);
    tree.table.print();
    let total = listing.entries.iter().map(|entry| entry.bytes).sum();
    println!(
        "\n{} in {} ({} entries)",
        human_bytes(total),
        show(root),
        listing.entries.len()
    );
    if tree.capped_dirs {
        println!("Tree truncated at {MAX_DESCENDANTS} descendant directory listings.");
    }
    if tree.capped_rows {
        println!("Tree truncated at {MAX_ROWS} displayed rows.");
    }
    if tree.partial {
        println!("Some entries could not be fully measured.");
        Ok(Exit::Partial)
    } else {
        Ok(Exit::Ok)
    }
}

impl Tree {
    fn add(&mut self, listing: &Listing, level: u8, depth: u8, show: &impl Fn(&Path) -> String) {
        self.partial |= listing.incomplete;
        for entry in listing.entries.iter().take(self.limit) {
            if self.remaining_rows == 0 {
                self.capped_rows = true;
                break;
            }
            self.remaining_rows -= 1;

            let mut label = if level == 1 {
                show(&entry.path)
            } else {
                format!(
                    "{}{}",
                    "  ".repeat(usize::from(level - 1)),
                    entry.path.file_name().unwrap_or_default().to_string_lossy()
                )
            };
            if entry.is_dir {
                label.push('/');
            }

            let descendant = if level < depth {
                listing.preload_identity(&entry.path).and_then(|identity| {
                    if self.remaining_rows == 0 {
                        self.capped_rows = true;
                        return None;
                    }
                    if self.remaining_dirs == 0 {
                        self.capped_dirs = true;
                        return None;
                    }
                    self.remaining_dirs -= 1;
                    Some(explore::tree_listing(
                        &entry.path,
                        Some(identity),
                        &self.cancel,
                    ))
                })
            } else {
                None
            };
            if listing.boundary_skips.contains(&entry.path) {
                label.push_str(" (filesystem boundary)");
            } else if let Some(Err(error)) = &descendant {
                self.partial = true;
                let _ = write!(
                    label,
                    " (unavailable: {})",
                    sanitize_display(&error.to_string())
                );
            } else if listing.unavailable.contains(&entry.path) {
                label.push_str(" (some contents unavailable)");
            }
            self.table
                .row([human_bytes(entry.bytes), entry.files.to_string(), label]);

            if let Some(Ok(children)) = descendant {
                self.add(&children, level + 1, depth, show);
            }
        }
    }
}
