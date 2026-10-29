//! raccoon's MCP server (`raccoon mcp`): the agent-facing API over stdio.
//!
//! Every call acts as an agent. Agents can scan, explore, ask for advice,
//! plan and apply, but `apply_plan` removes only what the policy marks
//! `auto`; everything else is queued for a human. There is deliberately no
//! tool that approves, rejects or restores: those need a human at the
//! terminal or in the TUI.
//!
//! Tool results are the same `raccoon.v1` documents `raccoon --json` prints,
//! and each tool declares their JSON Schema as its output schema.

mod calls;
mod tools;

use std::time::Duration;

use raccoon_core::Env;

pub use tools::Server;

/// How long `apply_plan` accepts a plan after `create_plan` made it.
pub const PLAN_TTL: Duration = Duration::from_secs(10 * 60);

/// Serves MCP on stdin/stdout until the client disconnects.
pub fn serve(env: Env) -> std::io::Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(tools::serve_stdio(Server::new(env, PLAN_TTL)))
}

#[cfg(test)]
mod tests;
