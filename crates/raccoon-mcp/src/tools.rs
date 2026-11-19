//! The MCP protocol side: tool declarations and the stdio transport.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use raccoon_core::Env;
use rmcp::ErrorData;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::ToolCallContext;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, Implementation, JsonObject,
    ServerCapabilities, ServerConfig,
};
use rmcp::service::RequestContext;
use rmcp::{RoleServer, ServerHandler, ServiceExt, tool, tool_handler, tool_router};
use tokio_util::sync::CancellationToken;

use crate::calls::{
    self, ApplyInput, Calls, ExplainInput, ExploreInput, HistoryInput, NoArgs, PlanInput, ScanInput,
};

const INSTRUCTIONS: &str = "raccoon finds reclaimable disk space (build artifacts, caches, \
dependency folders) and removes it under the user's policy. Workflow: scan → (optional) suggest → \
create_plan → apply_plan with dry_run → apply_plan. apply_plan removes only items whose action is \
`auto`. Items whose action is `ask` are not removed: they are queued for the user and come back as \
needs_approval, with next.human_command for the user to run in a terminal; the queue does not \
expire. You cannot approve, reject or restore anything: tell the user what is waiting instead. \
A plan must be applied within ttl_seconds and can be applied once (a failed apply can be retried); after an apply, scan again \
before making another plan.";

/// The MCP server. Tool calls run on blocking threads; cancelling a call
/// stops its scan, measurement or AI request.
#[derive(Debug, Clone)]
pub struct Server {
    calls: Arc<Calls>,
    tool_router: ToolRouter<Self>,
}

/// The output schema of a tool returning `kind` documents.
fn output(kind: &str) -> Arc<JsonObject> {
    Arc::new(raccoon_core::schema::tool_output(kind).expect("every tool kind has a schema"))
}

/// Mirrors MCP cancellation into the flag the core polls.
fn flag(token: &CancellationToken) -> Arc<AtomicBool> {
    let flag = Arc::new(AtomicBool::new(false));
    let set = Arc::clone(&flag);
    let token = token.clone();
    tokio::spawn(async move {
        token.cancelled().await;
        set.store(true, Ordering::Relaxed);
    });
    flag
}

/// Runs `f` off the async thread and turns its result into a tool result.
async fn blocking(f: impl FnOnce() -> calls::Result + Send + 'static) -> CallToolResult {
    let result = tokio::task::spawn_blocking(f).await.unwrap_or_else(|e| {
        Err(calls::ToolError {
            code: "error",
            message: format!("the call failed: {e}"),
        })
    });
    match result {
        Ok(doc) => CallToolResult::structured(doc),
        Err(e) => CallToolResult::structured_error(e.document()),
    }
}

#[tool_router]
impl Server {
    pub fn new(env: Env, plan_ttl: Duration) -> Self {
        Self {
            calls: Arc::new(Calls::new(env, plan_ttl)),
            tool_router: Self::tool_router(),
        }
    }

    #[tool(
        description = "Find cleanup candidates and what the user's policy allows for each: auto (removed without asking), ask (needs a human) or never. Read-only. Sizes are estimates. A full scan (no roots or rules) also reports Docker's reclaimable space with a command for the user; raccoon never runs it, and neither should you without the user's consent.",
        output_schema = output("scan"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn scan(
        &self,
        Parameters(input): Parameters<ScanInput>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        let cancel = flag(&ct);
        blocking(move || calls.scan(input, cancel)).await
    }

    #[tool(
        description = "List the cleanup rules: what each matches, its category and risk class.",
        output_schema = output("rules"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_rules(&self, _: Parameters<NoArgs>) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        blocking(move || calls.list_rules()).await
    }

    #[tool(
        description = "Measure the largest entries of a folder (default: home). Read-only; raccoon never removes what explore shows unless a rule matches it.",
        output_schema = output("explore"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn explore(
        &self,
        Parameters(input): Parameters<ExploreInput>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        let cancel = flag(&ct);
        blocking(move || calls.explore(&input, &cancel)).await
    }

    #[tool(
        description = "Ask the AI backend the user configured (ai.backend) which items of the last scan are safe to clean. Advice only: it never changes what the policy allows. A remote backend receives item metadata, never file contents.",
        output_schema = output("suggest"),
        annotations(read_only_hint = true, open_world_hint = true)
    )]
    async fn suggest(&self, _: Parameters<NoArgs>, ct: CancellationToken) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        let cancel = flag(&ct);
        blocking(move || calls.suggest(&cancel)).await
    }

    #[tool(
        description = "Make a plan from the last scan: `auto` items by default, `all` to include items that need a human, or exact ids. Returns plan.id for apply_plan; the plan expires after ttl_seconds.",
        output_schema = output("plan"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn create_plan(&self, Parameters(input): Parameters<PlanInput>) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        blocking(move || calls.create_plan(input)).await
    }

    #[tool(
        description = "Apply a plan from create_plan. Policy-limited: removes only `auto` items (deleted or moved to the trash per the user's config), queues `ask` items for a human and refuses `never` items. Each item is re-checked first. Use dry_run to preview; its next shows what a real run would ask the user to approve. A real run that succeeds uses the plan up; a failed one can be retried.",
        output_schema = output("apply"),
        annotations(read_only_hint = false, destructive_hint = true, idempotent_hint = false, open_world_hint = false)
    )]
    async fn apply_plan(
        &self,
        Parameters(input): Parameters<ApplyInput>,
        context: RequestContext<RoleServer>,
    ) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        // Newer clients name themselves in each request, older ones once at
        // initialize; the context covers both.
        let info = context.client_info();
        let client = calls::client_name(info.as_ref().map(|i| i.name.as_str()));
        blocking(move || calls.apply_plan(&input, &client)).await
    }

    #[tool(
        description = "List items waiting for a human's approval. Only the user can approve them, with `raccoon pending approve` or in the TUI.",
        output_schema = output("pending"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn list_pending(&self, _: Parameters<NoArgs>) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        blocking(move || calls.list_pending()).await
    }

    #[tool(
        description = "Explain the policy decision for one folder: which rule matches and each step that led to auto, ask or never.",
        output_schema = output("explain"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn explain_policy(
        &self,
        Parameters(input): Parameters<ExplainInput>,
        ct: CancellationToken,
    ) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        let cancel = flag(&ct);
        blocking(move || calls.explain_policy(&input, &cancel)).await
    }

    #[tool(
        description = "Past cleanup operations, most recent last, with each item's outcome.",
        output_schema = output("history"),
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn history(&self, Parameters(input): Parameters<HistoryInput>) -> CallToolResult {
        let calls = Arc::clone(&self.calls);
        blocking(move || calls.history(&input)).await
    }
}

impl Server {
    #[cfg(test)]
    pub(crate) fn tool_list(&self) -> Vec<rmcp::model::Tool> {
        self.tool_router.list_all()
    }
}

// The macro generates `async fn`s that only forward to the router.
#[allow(clippy::unused_async_trait_impl)]
#[tool_handler(router = self.tool_router)]
impl ServerHandler for Server {
    /// Routes calls like the generated handler, except that arguments the
    /// tool cannot parse come back as a `raccoon.v1` `usage` error document,
    /// like every other failure. The router has already converted the
    /// decoder's error into a single text block by this point.
    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let call = ToolCallContext::new(self, request, context);
        Ok(argument_usage(self.tool_router.call(call).await?))
    }

    fn get_info(&self) -> ServerConfig {
        let mut info = ServerConfig::new(ServerCapabilities::builder().enable_tools().build());
        info.server_info = Implementation::new("raccoon", env!("CARGO_PKG_VERSION"));
        info.instructions = Some(INSTRUCTIONS.to_owned());
        info
    }
}

fn argument_usage(response: CallToolResponse) -> CallToolResponse {
    if let CallToolResponse::Complete(result) = &response
        && result.is_error == Some(true)
        && result.structured_content.is_none()
        && let [content] = result.content.as_slice()
        && let Some(message) = content.as_text()
        && message
            .text
            .starts_with("failed to deserialize parameters:")
    {
        return CallToolResult::structured_error(raccoon_core::schema::error(
            "usage",
            &message.text,
        ))
        .into();
    }
    response
}

pub async fn serve_stdio(server: Server) -> std::io::Result<()> {
    let running = match server.serve(rmcp::transport::stdio()).await {
        Ok(running) => running,
        // Closed before the handshake, e.g. Ctrl-D in a terminal: not an
        // error.
        Err(rmcp::service::ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
        Err(e) => return Err(std::io::Error::other(e)),
    };
    running.waiting().await.map_err(std::io::Error::other)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::ContentBlock;

    #[test]
    fn preserves_unrelated_text_and_structured_tool_errors() {
        for original in [
            CallToolResult::error(vec![ContentBlock::text("backend unavailable")]),
            CallToolResult::structured_error(raccoon_core::schema::error(
                "not_found",
                "failed to deserialize parameters: unrelated",
            )),
        ] {
            let CallToolResponse::Complete(actual) = argument_usage(original.clone().into()) else {
                panic!("expected complete response");
            };
            assert_eq!(
                serde_json::to_value(actual).unwrap(),
                serde_json::to_value(original).unwrap()
            );
        }
    }
}
