//! `raccoon`: find and clean reclaimable disk space, safely.

mod args;
mod commands;
mod output;

use std::process::ExitCode;

use clap::Parser;
use clap::error::ErrorKind;
use raccoon_core::session::SessionError;
use raccoon_core::util::sanitize_display;

/// Process exit codes; documented in `--help`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    Ok = 0,
    Error = 1,
    Usage = 2,
    /// Some items were not removed: they need approval, changed, or failed.
    Partial = 3,
    /// Refused: by policy, or because the caller is not a human.
    Refused = 4,
}

impl From<Exit> for ExitCode {
    fn from(e: Exit) -> Self {
        Self::from(e as u8)
    }
}

/// On macOS, file-system metadata calls from more than about 8 threads
/// contend in the kernel and get slower, not faster (measured on the §12
/// benchmark; `dua` uses the same limit). `RAYON_NUM_THREADS` overrides it.
fn limit_walk_threads() {
    if cfg!(target_os = "macos") && std::env::var_os("RAYON_NUM_THREADS").is_none() {
        let available = std::thread::available_parallelism().map_or(8, usize::from);
        // Fails only if the pool already exists, which it cannot here.
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(available.min(8))
            .build_global();
    }
}

fn main() -> ExitCode {
    limit_walk_threads();
    let json = std::env::args_os().any(|a| a == "--json");
    let cli = match args::Cli::try_parse() {
        Ok(cli) => cli,
        Err(e)
            if json && !matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) =>
        {
            let message = e.render().to_string();
            let first = message
                .lines()
                .next()
                .unwrap_or_default()
                .trim_start_matches("error: ");
            let _ = output::error("usage", first);
            return Exit::Usage.into();
        }
        Err(e) => e.exit(),
    };
    match commands::run(cli) {
        Ok(exit) => exit.into(),
        Err(err) => {
            let (code, exit) = match (
                err.downcast_ref::<SessionError>(),
                err.downcast_ref::<raccoon_ai::AiError>(),
            ) {
                (Some(SessionError::NotHuman(_)), _) => ("not_human", Exit::Refused),
                (Some(SessionError::UnknownPending(_)), _) => ("not_found", Exit::Error),
                (
                    _,
                    Some(
                        raccoon_ai::AiError::NoBackend(_) | raccoon_ai::AiError::Unavailable { .. },
                    ),
                ) => ("ai_unavailable", Exit::Error),
                (_, Some(_)) => ("ai_failed", Exit::Error),
                _ => ("error", Exit::Error),
            };
            let message = format!("{err:#}");
            if json {
                // Keep stdout parseable for agents even on failure.
                let _ = output::error(code, &message);
            } else {
                eprintln!("raccoon: {}", sanitize_display(&message));
            }
            exit.into()
        }
    }
}
