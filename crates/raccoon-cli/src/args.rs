//! Command-line interface definition.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

const GLOSSARY: &str = "\
Risk (how much you could lose):
  regenerable     rebuilt automatically by its tool (build output, compiler caches)
  redownloadable  comes back after a download or long rebuild (package caches, venvs, models)
  review          may contain your own data; always needs a human

Action (what the policy allows):
  auto   may be removed without asking
  ask    requires your approval: requests from agents go to `raccoon pending`
  never  will not be removed

Exit codes: 0 ok, 1 error, 2 usage,
3 partial (some entries could not be measured or some items were skipped),
4 refused (by policy, or the operation needs a human at a terminal).";

#[derive(Debug, Parser)]
#[command(
    name = "raccoon",
    version,
    about = "Find and clean reclaimable disk space, safely",
    long_about = "Review large videos, images, audio, installers, archives, documents and disk images; clean caches and build artifacts.\n\n\
        Personal files always require human review and go to Trash. \
        Every item has a risk class and passes through your policy before anything is removed. \
        Agents (MCP, --as-agent, or no terminal) can only remove items the policy marks `auto`; \
        everything else waits for a human in `raccoon pending`.",
    after_help = GLOSSARY
)]
pub struct Cli {
    /// Print machine-readable JSON (schema raccoon.v1) to stdout.
    #[arg(long, global = true)]
    pub json: bool,

    /// Without a subcommand, raccoon opens the TUI on a terminal.
    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Open the interactive terminal UI (the default on a terminal).
    Tui(ScanArgs),
    /// Scan for cleanup candidates and show what the policy would do.
    #[command(after_help = GLOSSARY)]
    Scan(ScanCommandArgs),
    /// Show the largest entries in a directory (read-only).
    Explore {
        /// Directory to inspect (default: home).
        path: Option<PathBuf>,
        /// Show at most this many entries per directory, or files overall with --files-only.
        #[arg(long, default_value_t = 25)]
        limit: usize,
        /// Directory levels to search (default: 1, or recursive with --files-only).
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=5))]
        depth: Option<u8>,
        /// Rank regular files across the search and omit directory rows.
        #[arg(long)]
        files_only: bool,
    },
    /// Find byte-identical regular files without removing anything.
    Duplicates {
        /// Explicit directory to search.
        path: PathBuf,
        /// Minimum logical file size (accepts sizes such as 10MiB).
        #[arg(long, default_value = "1", value_parser = parse_size)]
        min_size: u64,
    },
    /// Inventory possible leftovers from a previously recorded macOS app.
    Leftovers {
        #[command(subcommand)]
        action: LeftoversAction,
    },
    /// Save and compare read-only Explore observations.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Ask an AI model which items look safe to clean (advice only).
    ///
    /// Suggestions never change what the policy allows. The default backend is
    /// the on-device Apple model. CLI adapters receive item metadata
    /// such as paths relative to home, sizes and ages.
    Suggest(SuggestArgs),
    /// Scan and write a plan of items to remove.
    Plan(PlanArgs),
    /// Apply a plan written by `raccoon plan`.
    Apply(ApplyArgs),
    /// Review items that agents asked to remove.
    Pending {
        #[command(subcommand)]
        action: Option<PendingAction>,
    },
    /// Show past cleanup operations.
    History {
        /// Show at most this many operations.
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
    /// Restore trashed items from an operation (default: the latest one).
    Restore {
        /// Operation id from `raccoon history`.
        op_id: Option<String>,
    },
    /// Inspect and edit the cleanup policy.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// List the built-in and configured cleanup rules.
    Rules,
    /// Serve the MCP tools on stdin/stdout for an AI agent (always agent
    /// authority; nothing can be approved through it).
    Mcp,
    /// Open the desktop experience after a native confirmation.
    #[cfg(feature = "web")]
    Desktop,
    /// Open the views in your browser, served on 127.0.0.1 only
    /// (acts as you; needs an interactive terminal to start).
    #[cfg(feature = "web")]
    Web {
        /// Port to listen on (default: any free port).
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Print the link instead of opening the browser.
        #[arg(long)]
        no_open: bool,
        /// Stop after this many minutes without a request.
        #[arg(long, default_value_t = 30, value_parser = clap::value_parser!(u64).range(1..=1440))]
        idle_minutes: u64,
    },
    /// Print a shell completion script.
    Completions { shell: clap_complete::Shell },
}

#[derive(Debug, Subcommand)]
pub enum LeftoversAction {
    /// Record an app bundle and its identifier before uninstalling it.
    Record {
        /// Path to the installed .app bundle.
        app: PathBuf,
        /// Create a new private record here.
        #[arg(long)]
        output: PathBuf,
    },
    /// Check for exact bundle-ID cache and log paths after uninstalling.
    Report { record: PathBuf },
}

#[derive(Debug, Subcommand)]
pub enum SnapshotAction {
    /// Capture a folder listing in a new private file.
    Save {
        path: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u8).range(1..=5))]
        depth: u8,
    },
    /// Show a stored snapshot without walking the disk.
    Show { file: PathBuf },
    /// Compare two complete snapshots of the same root and depth.
    Diff { before: PathBuf, after: PathBuf },
}

#[derive(Debug, Args)]
pub struct ScanCommandArgs {
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Show item and group IDs in the text table.
    #[arg(long)]
    pub show_ids: bool,
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Filter by path, min:100 (MiB), older:30d, ext:zip or kind:screenshots/screen-recordings/old-downloads/recent-downloads.
    #[arg(long, default_value = "", value_parser = parse_filter)]
    pub filter: String,
    /// Directories to search for personal files, caches and build artifacts (default: home).
    pub roots: Vec<PathBuf>,
    /// Ignore items smaller than this, e.g. 10M or 1G (personal files also have category minimums).
    #[arg(long, value_parser = parse_size, default_value = "1M")]
    pub min_size: u64,
    /// Only use these rule ids (repeatable).
    #[arg(long = "rule")]
    pub rules: Vec<String>,
}

fn parse_filter(text: &str) -> Result<String, String> {
    raccoon_core::filter::Filter::parse(text.to_owned(), raccoon_core::util::now())
        .map(|_| text.to_owned())
}

impl ScanArgs {
    /// The arguments of a bare `raccoon tui`, with clap's own defaults.
    pub fn defaults() -> Self {
        let cli = Cli::parse_from(["raccoon", "tui"]);
        match cli.command {
            Some(Command::Tui(args)) => args,
            _ => unreachable!("`raccoon tui` parses to the Tui command"),
        }
    }
}

/// Agent names end up in history and on screen: keep them short and plain.
fn parse_client(raw: &str) -> Result<String, String> {
    let valid = !raw.is_empty()
        && raw.len() <= raccoon_core::journal::MAX_CLIENT_LEN
        && raw.chars().all(raccoon_core::journal::is_client_char);
    if valid {
        Ok(raw.to_owned())
    } else {
        Err("use 1-32 letters, digits, '.', '_' or '-'".to_owned())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SelectMode {
    /// Items the policy allows without asking.
    Auto,
    /// Every item the policy does not refuse.
    All,
}

#[derive(Debug, Args)]
pub struct SuggestArgs {
    #[command(flatten)]
    pub scan: ScanArgs,
    /// auto, apple-fm, claude, codex, gemini, pi, or a configured adapter name.
    #[arg(long)]
    pub backend: Option<String>,
}

#[derive(Debug, Args)]
pub struct PlanArgs {
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Which items to include.
    #[arg(long, value_enum, default_value_t = SelectMode::Auto, conflicts_with = "ids")]
    pub select: SelectMode,
    /// Include exactly these item ids (repeatable); a group id (g-…) adds
    /// its members.
    #[arg(long = "id")]
    pub ids: Vec<String>,
    /// Where to write the plan (default: the raccoon state directory).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ApplyArgs {
    /// Plan file, or `-` to read it from stdin.
    pub plan: PathBuf,
    /// Skip the confirmation prompt (only honored on an interactive terminal).
    #[arg(short, long)]
    pub yes: bool,
    /// Act as an agent: remove only `auto` items and queue the rest.
    #[arg(long)]
    pub as_agent: bool,
    /// Name recorded for the agent in history and the pending queue.
    #[arg(long, default_value = "cli", value_parser = parse_client)]
    pub client: String,
    /// Show what would happen without removing anything.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Subcommand)]
pub enum PendingAction {
    /// List queued items (default).
    List,
    /// Approve and remove queued items (human at a terminal only).
    Approve(PendingSelect),
    /// Drop queued items without removing them (human at a terminal only).
    Reject(PendingSelect),
}

#[derive(Debug, Args)]
pub struct PendingSelect {
    /// Item ids from `raccoon pending list`.
    #[arg(required_unless_present = "all")]
    pub ids: Vec<String>,
    /// Select every queued item.
    #[arg(long, conflicts_with = "ids")]
    pub all: bool,
    /// Remember the answer for these paths (always/never clean).
    #[arg(long)]
    pub remember: bool,
}

#[derive(Debug, Subcommand)]
pub enum PolicyAction {
    /// Print the effective configuration.
    Show,
    /// Explain how the policy decides for a path.
    Explain { path: PathBuf },
    /// Write a commented default config file if none exists.
    Init,
    /// Remember an answer for a path (human at a terminal only).
    ///
    /// `never` always applies; `always` applies in the per-directory profile.
    Remember {
        path: PathBuf,
        #[arg(value_enum)]
        answer: RememberArg,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RememberArg {
    Always,
    Never,
    Forget,
}

/// Parses sizes such as `500`, `10K`, `1.5G` (binary units).
pub fn parse_size(raw: &str) -> Result<u64, String> {
    let text = raw.trim();
    let split = text
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let value: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("invalid size {raw:?}"))?;
    let multiplier: f64 = match unit
        .trim()
        .to_ascii_uppercase()
        .trim_end_matches("IB")
        .trim_end_matches('B')
    {
        "" => 1.0,
        "K" => 1024.0,
        "M" => 1024.0 * 1024.0,
        "G" => 1024.0 * 1024.0 * 1024.0,
        "T" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => return Err(format!("invalid size unit in {raw:?}")),
    };
    let bytes = value * multiplier;
    if !bytes.is_finite() || bytes < 0.0 || bytes > 2f64.powi(63) {
        return Err(format!("size out of range: {raw:?}"));
    }
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    Ok(bytes as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn tui_defaults_match_clap() {
        let args = ScanArgs::defaults();
        assert_eq!(args.min_size, 1024 * 1024);
        assert!(args.roots.is_empty() && args.rules.is_empty());
    }

    #[test]
    fn client_names_are_restricted() {
        assert!(parse_client("claude-code_1.0").is_ok());
        assert!(parse_client("bot\u{202E}x").is_err());
        assert!(parse_client("").is_err());
        assert!(parse_client(&"a".repeat(33)).is_err());
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("512"), Ok(512));
        assert_eq!(parse_size("10K"), Ok(10 * 1024));
        assert_eq!(parse_size("1.5g"), Ok(1_610_612_736));
        assert_eq!(parse_size("2MiB"), Ok(2 * 1024 * 1024));
        assert_eq!(parse_size("3 MB"), Ok(3 * 1024 * 1024));
        assert!(parse_size("-1").is_err());
        assert!(parse_size("1X").is_err());
        assert!(parse_size("abc").is_err());
    }
}
