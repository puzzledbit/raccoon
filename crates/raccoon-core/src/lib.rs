//! Core engine for raccoon: finds reclaimable disk space, decides what may be
//! removed under the user's policy, and removes it safely.
//!
//! The crate has no UI and no async runtime. Frontends (CLI, TUI, MCP, web)
//! drive it through [`scan`], [`plan`] and [`exec`].

#[cfg(not(unix))]
compile_error!("raccoon currently supports Unix-like systems (macOS and Linux) only");

pub mod app_record;
pub mod config;
pub mod dashboard;
pub mod desktop;
pub mod docker;
pub mod document;
pub mod duplicates;
pub mod env;
pub mod exec;
pub mod explore;
mod file_copy;
pub mod filter;
pub mod fsat;
pub mod git;
pub mod group;
pub mod insights;
pub mod inventory;
pub mod journal;
pub mod pending;
pub mod personal;
pub mod plan;
pub mod policy;
pub mod process;
pub mod protect;
pub mod remove;
pub mod restore;
pub mod rules;
pub mod scan;
pub mod schema;
pub mod session;
pub mod size;
pub mod snapshot;
pub mod time;
pub mod transfer;
pub mod util;
pub mod workflows;

pub use config::Config;
pub use env::Env;
pub use rules::{Category, Risk, Rule};
pub use scan::{Item, ScanOptions, ScanReport};
pub use session::Session;
