//! Rendering: JSON envelopes for machines, aligned tables for humans.

use std::io::{self, Write};

use raccoon_core::util::sanitize_display;
use serde::Serialize;

pub const SCHEMA: &str = "raccoon.v1";

#[derive(Serialize)]
struct Envelope<'a, T: Serialize> {
    schema: &'static str,
    kind: &'a str,
    #[serde(flatten)]
    data: &'a T,
}

/// Prints `data` as a `raccoon.v1` JSON document of the given kind.
pub fn json<T: Serialize>(kind: &str, data: &T) -> anyhow::Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(
        &mut out,
        &Envelope {
            schema: SCHEMA,
            kind,
            data,
        },
    )?;
    writeln!(out)?;
    Ok(())
}

/// Prints a `raccoon.v1` error document with a machine-readable `code`.
pub fn error(code: &str, message: &str) -> anyhow::Result<()> {
    json(
        "error",
        &serde_json::json!({ "code": code, "error": message }),
    )
}

/// The canonical (serde) name of a value, e.g. `per-directory` or
/// `ai-models`, so human output uses the same words as config and JSON.
pub fn name<T: Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(e) => format!("<{e}>"),
    }
}

/// A plain-text table. Cells are sanitized so file names cannot inject
/// terminal escape sequences.
#[derive(Debug, Default)]
pub struct Table {
    rows: Vec<Vec<String>>,
    /// Columns aligned to the right (numbers).
    right: Vec<usize>,
}

impl Table {
    pub fn new(header: &[&str]) -> Self {
        Self {
            rows: vec![header.iter().map(|h| (*h).to_owned()).collect()],
            right: Vec::new(),
        }
    }

    pub fn right_align(mut self, columns: &[usize]) -> Self {
        self.right = columns.to_vec();
        self
    }

    pub fn row<const N: usize>(&mut self, cells: [String; N]) {
        self.rows
            .push(cells.into_iter().map(|c| sanitize_display(&c)).collect());
    }

    pub fn print(&self) {
        let columns = self.rows.iter().map(Vec::len).max().unwrap_or(0);
        let widths: Vec<usize> = (0..columns)
            .map(|c| {
                self.rows
                    .iter()
                    .filter_map(|r| r.get(c))
                    .map(|s| s.chars().count())
                    .max()
                    .unwrap_or(0)
            })
            .collect();
        let mut out = io::stdout().lock();
        for row in &self.rows {
            let mut line = String::new();
            for (c, cell) in row.iter().enumerate() {
                let last = c + 1 == row.len();
                let pad = widths[c].saturating_sub(cell.chars().count());
                if self.right.contains(&c) {
                    line.push_str(&" ".repeat(pad));
                    line.push_str(cell);
                } else {
                    line.push_str(cell);
                    if !last {
                        line.push_str(&" ".repeat(pad));
                    }
                }
                if !last {
                    line.push_str("  ");
                }
            }
            // A closed stdout (e.g. piped into `head`) is not an error.
            if writeln!(out, "{line}").is_err() {
                return;
            }
        }
    }
}
