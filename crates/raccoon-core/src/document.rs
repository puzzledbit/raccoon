//! The bodies of `raccoon.v1` documents that several frontends produce, so
//! the CLI and the MCP server cannot drift apart. Each type serializes to
//! the matching `$defs/doc_<kind>` of the schema (without `schema`/`kind`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use serde::Serialize;

use crate::docker::DockerUsage;
use crate::explore::{self, Entry};
use crate::journal::{Journal, Operation, operations};
use crate::policy::{Decided, Decision, Policy};
use crate::scan::{self, Item, ScanReport, ScanWarning};
use crate::session::{Session, Totals};
use crate::size::Progress;

/// `scan`: every item with the policy's decision.
#[derive(Debug, Serialize)]
pub struct ScanDocument<'a> {
    pub roots: &'a [PathBuf],
    pub items: Vec<Decided<'a>>,
    pub warnings: &'a [ScanWarning],
    pub totals: Totals,
    pub elapsed_ms: u64,
    /// Docker's own estimate, reported for the user to act on; absent when
    /// docker is not installed or the scan was limited to roots or rules.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docker: Option<DockerUsage>,
}

impl<'a> ScanDocument<'a> {
    pub fn new(
        report: &'a ScanReport,
        policy: &Policy<'_>,
        now: i64,
        docker: Option<DockerUsage>,
    ) -> Self {
        let items = policy.decide_all(&report.items, now);
        Self {
            roots: &report.roots,
            totals: Totals::of(&items),
            items,
            warnings: &report.warnings,
            elapsed_ms: report.elapsed_ms,
            docker,
        }
    }
}

/// `explore`: the largest entries of a folder.
#[derive(Debug, Serialize)]
pub struct ExploreDocument {
    pub path: PathBuf,
    pub total_bytes: u64,
    pub total_entries: usize,
    /// The largest `limit` entries.
    pub entries: Vec<Entry>,
}

impl ExploreDocument {
    pub fn measure_files(
        dir: &Path,
        depth: Option<u8>,
        limit: usize,
        cancel: &AtomicBool,
    ) -> io::Result<(Self, bool)> {
        let report = explore::largest_files(dir, depth, limit, cancel)?;
        Ok((
            Self {
                path: dir.to_path_buf(),
                entries: report.entries,
                total_bytes: report.total_bytes,
                total_entries: report.total_files,
            },
            report.incomplete,
        ))
    }

    pub fn measure(dir: &Path, limit: usize, cancel: &AtomicBool) -> io::Result<Self> {
        let mut entries = explore::children(dir, &Progress::default(), cancel)?;
        let total_bytes = entries.iter().map(|e| e.bytes).sum();
        let total_entries = entries.len();
        entries.truncate(limit);
        Ok(Self {
            path: dir.to_path_buf(),
            total_bytes,
            total_entries,
            entries,
        })
    }
}

/// `explain`: which rule matches a path and how the policy decided.
#[derive(Debug, Serialize)]
pub struct ExplainDocument {
    pub path: PathBuf,
    pub matched: bool,
    /// Set when `matched`; `item.rule_id` names the rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub item: Option<Item>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
}

impl ExplainDocument {
    /// `path` must be canonical.
    pub fn new(
        session: &Session,
        path: &Path,
        now: i64,
        cancel: &AtomicBool,
    ) -> Result<Self, ExplainError> {
        let Some(rule) = session
            .catalog
            .rules()
            .iter()
            .find(|r| r.matches_path(&session.env, path))
        else {
            return Ok(Self {
                path: path.to_path_buf(),
                matched: false,
                item: None,
                decision: None,
            });
        };
        let item = scan::inspect(rule, path, cancel).map_err(ExplainError::Measure)?;
        let decision = session.policy()?.decide(&item, now);
        Ok(Self {
            path: path.to_path_buf(),
            matched: true,
            item: Some(item),
            decision: Some(decision),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ExplainError {
    #[error("cannot measure it: {0}")]
    Measure(io::Error),
    #[error(transparent)]
    Config(#[from] crate::config::ConfigError),
}

/// `history`: the most recent operations, oldest first.
#[derive(Debug, Serialize)]
pub struct HistoryDocument {
    pub operations: Vec<Operation>,
    pub skipped_lines: usize,
}

impl HistoryDocument {
    pub fn read(journal: &Journal, limit: usize) -> io::Result<Self> {
        let records = journal.read()?;
        let mut ops = operations(&records.entries);
        ops.drain(..ops.len().saturating_sub(limit));
        Ok(Self {
            operations: ops,
            skipped_lines: records.skipped,
        })
    }
}
