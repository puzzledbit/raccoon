//! Advisors backed by the user's own coding-agent CLIs. raccoon passes no
//! credentials: each CLI uses its existing login.
//!
//! Both run without a shell, from an empty temporary directory, with tools
//! and the user's extensions (MCP servers, plugins, hooks) disabled, and
//! under a timeout. The prompt goes on stdin so it never appears in the
//! process list.

use std::ffi::OsString;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use raccoon_core::process::{self, Limits, RunError};
use raccoon_core::util::sanitize_display;

use crate::{Advisor, AiError, Availability, response_schema};

const TIMEOUT: Duration = Duration::from_secs(180);
/// An answer for 150 items is a few tens of kilobytes.
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
/// Items per request: enough for a full scan, small enough to stay cheap.
const MAX_ITEMS: usize = 150;

/// Codex features that could let the model act instead of answer: run
/// commands, use the user's apps, plugins, MCP tools or hooks, search or
/// browse the web, or spawn agents. All are switched off for raccoon's
/// request. Checked against `codex features list` of codex-cli 0.164.0
/// and 0.166.0; newer versions may add tools that need adding here.
const CODEX_DISABLED_FEATURES: &[&str] = &[
    "shell_tool",
    "unified_exec",
    "unified_exec_tty",
    "apps",
    "plugins",
    "remote_plugin",
    "hooks",
    "multi_agent",
    "browser_use",
    "browser_use_external",
    "in_app_browser",
    "computer_use",
    "image_generation",
    "view_image",
    "code_mode_host",
    "skill_search",
    "skill_mcp_dependency_install",
    "tool_suggest",
    "standalone_web_search",
    "web_search_request",
    "web_search_cached",
];

fn prompt(instructions: &str, items: &str) -> Vec<u8> {
    format!("{instructions}\n\nItems (JSON):\n{items}\n").into_bytes()
}

/// Finds `program` in `PATH` unless it is already a path.
fn locate(program: &Path) -> Option<PathBuf> {
    let executable = |p: &Path| {
        std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    if program.components().count() > 1 {
        return executable(program).then(|| program.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(program))
        .find(|candidate| executable(candidate))
}

fn availability(program: &Path) -> Availability {
    if locate(program).is_some() {
        Availability::Available
    } else {
        Availability::Unavailable(format!(
            "`{}` is not installed or not on PATH",
            program.display()
        ))
    }
}

/// The most useful line of a failed run: a JSON `result` field if the CLI
/// printed its envelope, else the last line of stderr or stdout.
fn failure_text(out: &process::Output) -> String {
    if let Ok(envelope) = serde_json::from_slice::<serde_json::Value>(&out.stdout)
        && let Some(result) = envelope["result"].as_str()
        && !result.trim().is_empty()
    {
        return result.trim().to_owned();
    }
    [&out.stderr, &out.stdout]
        .iter()
        .map(|b| String::from_utf8_lossy(b).trim().to_owned())
        .find(|t| !t.is_empty())
        .and_then(|t| t.lines().last().map(str::to_owned))
        .unwrap_or_default()
}

struct Run<'a> {
    backend: &'static str,
    program: &'a Path,
    args: Vec<OsString>,
    stdin: Vec<u8>,
    cwd: &'a Path,
    timeout: Duration,
    cancel: &'a AtomicBool,
    /// Shown after a failure, e.g. how to log in.
    hint: &'static str,
}

fn run(spec: &Run<'_>) -> Result<process::Output, AiError> {
    run_configured(spec, |_| {})
}

fn run_configured(
    spec: &Run<'_>,
    configure: impl FnOnce(&mut Command),
) -> Result<process::Output, AiError> {
    let out = run_any_status_with(spec, configure)?;
    if !out.status.success() {
        let text: String = failure_text(&out).chars().take(300).collect();
        return Err(AiError::Backend {
            backend: spec.backend,
            message: format!("{} ({})", sanitize_display(&text), spec.hint),
        });
    }
    Ok(out)
}

/// Runs the backend and returns its output whatever its exit status.
fn run_any_status(spec: &Run<'_>) -> Result<process::Output, AiError> {
    run_any_status_with(spec, |_| {})
}

fn run_any_status_with(
    spec: &Run<'_>,
    configure: impl FnOnce(&mut Command),
) -> Result<process::Output, AiError> {
    let mut cmd = Command::new(spec.program);
    cmd.args(&spec.args).current_dir(spec.cwd);
    configure(&mut cmd);
    let limits = Limits {
        timeout: spec.timeout,
        max_output: MAX_OUTPUT,
        cancel: Some(spec.cancel),
    };
    let backend = spec.backend;
    let out = process::run_with(cmd, Some(&spec.stdin), limits).map_err(|e| match e {
        RunError::Cancelled { .. } => AiError::Cancelled { backend },
        other => AiError::Backend {
            backend,
            message: other.to_string(),
        },
    })?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdapterKind {
    Gemini,
    Pi,
    Custom,
}

pub(crate) struct CliAdapter {
    kind: AdapterKind,
    program: PathBuf,
    args: Vec<OsString>,
}

impl CliAdapter {
    pub(crate) fn builtin(kind: AdapterKind, model: Option<&str>) -> Self {
        let (program, flags): (&str, &[&str]) = match kind {
            AdapterKind::Gemini => (
                "gemini",
                &[
                    "--output-format",
                    "json",
                    "--approval-mode",
                    "plan",
                    "--admin-policy",
                    "deny-tools.toml",
                    "--prompt",
                    "Answer the request supplied on stdin.",
                ],
            ),
            AdapterKind::Pi => (
                "pi",
                &[
                    "--print",
                    "--no-session",
                    "--no-tools",
                    "--no-extensions",
                    "--no-skills",
                    "--no-prompt-templates",
                    "--no-themes",
                    "--no-context-files",
                ],
            ),
            AdapterKind::Custom => unreachable!("custom adapters have an explicit program"),
        };
        let mut args: Vec<_> = flags.iter().map(OsString::from).collect();
        if let Some(model) = model {
            args.extend([OsString::from("--model"), OsString::from(model)]);
        }
        Self {
            kind,
            program: program.into(),
            args,
        }
    }

    pub(crate) fn custom(config: &raccoon_core::config::AiAdapter) -> Self {
        Self {
            kind: AdapterKind::Custom,
            program: config.program.clone(),
            args: config.args.iter().map(OsString::from).collect(),
        }
    }

    fn prepare(&self, cwd: &Path) -> Result<(), AiError> {
        if self.kind != AdapterKind::Gemini {
            return Ok(());
        }
        let prepare = || -> std::io::Result<()> {
            let home = cwd.join(".gemini");
            std::fs::create_dir(&home)?;
            std::fs::write(
                home.join("settings.json"),
                r#"{"security":{"auth":{"selectedType":"gemini-api-key"},"disableYoloMode":true},"hooksConfig":{"enabled":false}}"#,
            )?;
            std::fs::write(
                cwd.join("deny-tools.toml"),
                "[[rule]]\ntoolName = \"*\"\ndecision = \"deny\"\npriority = 999\n",
            )
        };
        prepare().map_err(|error| AiError::Backend {
            backend: self.name(),
            message: format!("cannot prepare isolated Gemini profile: {error}"),
        })
    }
}

impl Advisor for CliAdapter {
    fn name(&self) -> &'static str {
        match self.kind {
            AdapterKind::Gemini => "gemini",
            AdapterKind::Pi => "pi",
            AdapterKind::Custom => "custom-cli",
        }
    }

    fn provider(&self) -> &'static str {
        match self.kind {
            AdapterKind::Gemini => "Google",
            AdapterKind::Pi => "the configured Pi model provider",
            AdapterKind::Custom => "your configured command and its model provider",
        }
    }

    fn remote(&self) -> bool {
        true
    }
    fn max_items(&self) -> usize {
        MAX_ITEMS
    }
    fn availability(&self) -> Availability {
        if self.kind == AdapterKind::Custom
            && !self.program.is_absolute()
            && self.program.parent() != Some(Path::new(""))
        {
            return Availability::Unavailable(
                "use an absolute executable path or a command on PATH".into(),
            );
        }
        match availability(&self.program) {
            Availability::Available
                if self.kind == AdapterKind::Gemini
                    && std::env::var_os("GEMINI_API_KEY").is_none_or(|key| key.is_empty()) =>
            {
                Availability::Unavailable("set GEMINI_API_KEY in Raccoon's environment".into())
            }
            status => status,
        }
    }

    fn ask(&self, instructions: &str, items: &str, cancel: &AtomicBool) -> Result<String, AiError> {
        let backend = self.name();
        let cwd = scratch(backend)?;
        let program = locate(&self.program)
            .and_then(|path| std::path::absolute(path).ok())
            .ok_or_else(|| AiError::Unavailable {
                backend,
                reason: "executable not found; check PATH and permissions".into(),
            })?;
        self.prepare(cwd.path())?;
        // Gemini also processes @ references in headless input. Escape literal
        // @ characters in the JSON so filenames cannot trigger expansion.
        let items = if self.kind == AdapterKind::Gemini {
            std::borrow::Cow::Owned(items.replace('@', "\\u0040"))
        } else {
            std::borrow::Cow::Borrowed(items)
        };
        let request = format!(
            "{instructions}\nReturn only JSON matching this schema:\n{}",
            response_schema()
        );
        let spec = Run {
            backend,
            program: &program,
            args: self.args.clone(),
            stdin: prompt(&request, &items),
            cwd: cwd.path(),
            timeout: TIMEOUT,
            cancel,
            hint: match self.kind {
                AdapterKind::Gemini => "check Gemini CLI and GEMINI_API_KEY",
                AdapterKind::Pi => "check Pi and your provider API key",
                AdapterKind::Custom => "check the configured adapter command",
            },
        };
        let out = run_configured(&spec, |cmd| match self.kind {
            AdapterKind::Gemini => {
                // Raccoon owns this fresh directory and supplies its tool policy.
                cmd.env("GEMINI_CLI_HOME", cwd.path())
                    .env("GEMINI_CLI_TRUST_WORKSPACE", "true");
            }
            AdapterKind::Pi => {
                cmd.env("PI_CODING_AGENT_DIR", cwd.path());
            }
            AdapterKind::Custom => {}
        })?;
        if self.kind == AdapterKind::Gemini {
            let envelope: serde_json::Value =
                serde_json::from_slice(&out.stdout).map_err(|error| AiError::BadAnswer {
                    backend,
                    message: error.to_string(),
                })?;
            return envelope["response"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| AiError::BadAnswer {
                    backend,
                    message: "missing Gemini response field".into(),
                });
        }
        String::from_utf8(out.stdout).map_err(|error| AiError::BadAnswer {
            backend,
            message: error.to_string(),
        })
    }
}

fn scratch(backend: &'static str) -> Result<tempfile::TempDir, AiError> {
    tempfile::Builder::new()
        .prefix("raccoon-ai-")
        .tempdir()
        .map_err(|e| AiError::Backend {
            backend,
            message: format!("cannot create a working directory: {e}"),
        })
}

/// `claude -p` from Claude Code, with every tool and extension disabled.
#[derive(Debug, Clone)]
pub struct ClaudeCli {
    program: PathBuf,
    model: Option<String>,
    timeout: Duration,
}

impl ClaudeCli {
    pub fn new(model: Option<String>) -> Self {
        Self::with_program(Path::new("claude"), model)
    }

    pub fn with_program(program: &Path, model: Option<String>) -> Self {
        Self {
            program: program.to_path_buf(),
            model,
            timeout: TIMEOUT,
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

impl Advisor for ClaudeCli {
    fn name(&self) -> &'static str {
        "claude"
    }

    fn provider(&self) -> &'static str {
        "Anthropic"
    }

    fn remote(&self) -> bool {
        true
    }

    fn max_items(&self) -> usize {
        MAX_ITEMS
    }

    fn availability(&self) -> Availability {
        availability(&self.program)
    }

    fn ask(&self, instructions: &str, items: &str, cancel: &AtomicBool) -> Result<String, AiError> {
        let dir = scratch(self.name())?;
        let mut args: Vec<OsString> = [
            "-p",
            "--output-format",
            "json",
            "--tools",
            "",
            "--json-schema",
            &response_schema().to_string(),
            "--no-session-persistence",
            "--safe-mode",
            "--strict-mcp-config",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        if let Some(model) = &self.model {
            args.extend([OsString::from("--model"), OsString::from(model)]);
        }
        let out = run(&Run {
            backend: self.name(),
            program: &self.program,
            args,
            stdin: prompt(instructions, items),
            cwd: dir.path(),
            timeout: self.timeout,
            cancel,
            hint: "run `claude` once in a terminal to check that you are logged in",
        })?;
        let bad = |message: String| AiError::BadAnswer {
            backend: "claude",
            message,
        };
        let envelope: serde_json::Value =
            serde_json::from_slice(&out.stdout).map_err(|e| bad(e.to_string()))?;
        if envelope["is_error"].as_bool() == Some(true) {
            return Err(AiError::Backend {
                backend: self.name(),
                message: sanitize_display(envelope["result"].as_str().unwrap_or("unknown error")),
            });
        }
        match (&envelope["structured_output"], &envelope["result"]) {
            (structured, _) if structured.is_object() => Ok(structured.to_string()),
            (_, serde_json::Value::String(text)) => Ok(text.clone()),
            _ => Err(bad("no structured_output or result in the reply".to_owned())),
        }
    }
}

/// `codex exec` from the Codex CLI: read-only sandbox, the user's config
/// ignored, and every tool feature disabled.
#[derive(Debug, Clone)]
pub struct CodexCli {
    program: PathBuf,
    model: Option<String>,
    timeout: Duration,
    /// The lockdown check, run at most once per advisor: a request checks
    /// availability and then asks, and each check starts codex. Callers make
    /// a new advisor per request, so a result never outlives one (a clone
    /// carries it along).
    lockdown: OnceLock<Availability>,
}

impl CodexCli {
    pub fn new(model: Option<String>) -> Self {
        Self::with_program(Path::new("codex"), model)
    }

    pub fn with_program(program: &Path, model: Option<String>) -> Self {
        Self {
            program: program.to_path_buf(),
            model,
            timeout: TIMEOUT,
            lockdown: OnceLock::new(),
        }
    }

    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

/// Item types that are only the model writing or thinking.
const CODEX_ANSWER_ITEMS: &[&str] = &["agent_message", "reasoning"];

/// What codex's event log (`--json`) says about a run that used no tool.
#[derive(Debug, PartialEq, Eq)]
enum CodexRun {
    /// The turn completed after the model wrote a message.
    Answered,
    /// The turn failed; codex's own error message.
    Failed(String),
}

/// Untrusted text from the event log, made safe and short for a message.
fn event_text(text: &str) -> String {
    sanitize_display(&text.chars().take(120).collect::<String>())
}

/// Reads codex's event log. Fails closed (`Err`, the reason): a command,
/// tool or MCP call, web search, file change, unknown event or unreadable
/// line rejects the run, and so does a log that does not show a finished
/// answer (no events at all, no message, or a turn that never completed).
/// The log is codex's own report, so this only catches what codex reports.
fn codex_run(events: &[u8]) -> Result<CodexRun, String> {
    let mut answered = false;
    let mut completed = false;
    let mut failure: Option<String> = None;
    for line in String::from_utf8_lossy(events).lines() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(event) = serde_json::from_str::<serde_json::Value>(line) else {
            return Err("printed an event raccoon cannot read".to_owned());
        };
        let kind = event["type"].as_str().unwrap_or("");
        // Anything after the turn completed is unexpected.
        completed = false;
        match kind {
            "thread.started" | "turn.started" => {}
            "turn.completed" => completed = true,
            "turn.failed" | "error" => {
                let message = event["error"]["message"]
                    .as_str()
                    .or_else(|| event["message"].as_str())
                    .unwrap_or("no reason given");
                failure = Some(event_text(message));
            }
            "item.started" | "item.updated" | "item.completed" => {
                let Some(item_kind) = event["item"]["type"].as_str() else {
                    return Err(format!("reported `{kind}` without an item type"));
                };
                // codex reports its own problems as `error` items.
                if item_kind == "error" {
                    let message = event["item"]["message"]
                        .as_str()
                        .unwrap_or("no reason given");
                    failure = Some(event_text(message));
                    continue;
                }
                if !CODEX_ANSWER_ITEMS.contains(&item_kind) {
                    return Err(format!("used a tool (`{}`)", event_text(item_kind)));
                }
                answered |= item_kind == "agent_message" && kind == "item.completed";
            }
            other => return Err(format!("reported `{}`", event_text(other))),
        }
    }
    if let Some(message) = failure {
        return Ok(CodexRun::Failed(message));
    }
    if answered && completed {
        Ok(CodexRun::Answered)
    } else {
        Err("did not report a finished answer".to_owned())
    }
}

/// What to try when codex fails.
const HINT: &str =
    "run `codex` once in a terminal to check that you are logged in and the model is available";

/// Codex features that execute commands. raccoon refuses to use codex while
/// any of them is still on after its `--disable` flags.
const CODEX_EXEC_FEATURES: &[&str] = &["shell_tool", "unified_exec", "unified_exec_tty"];

impl CodexCli {
    /// Asks codex which features are actually on with raccoon's flags, and
    /// fails closed unless every command-running feature is off. codex-cli
    /// 0.164.0 and 0.166.0 (the versions measured) keep `unified_exec` on
    /// regardless (a real run on 0.164.0 executed commands), so codex is
    /// unavailable there.
    fn exec_lockdown(&self) -> Availability {
        self.lockdown.get_or_init(|| self.check_lockdown()).clone()
    }

    fn check_lockdown(&self) -> Availability {
        // An empty CODEX_HOME mirrors `--ignore-user-config` of the real
        // call: the user's config must not make this check look safer than
        // the request will be.
        let empty_home = match scratch(self.name()) {
            Ok(dir) => dir,
            Err(e) => return Availability::Unavailable(e.to_string()),
        };
        let mut cmd = Command::new(&self.program);
        cmd.env("CODEX_HOME", empty_home.path())
            .current_dir(empty_home.path());
        for feature in CODEX_DISABLED_FEATURES {
            cmd.args(["--disable", feature]);
        }
        cmd.args(["features", "list"]);
        let out = match process::run(cmd, None, Duration::from_secs(20)) {
            Ok(out) if out.status.success() => out,
            Ok(out) => {
                return Availability::Unavailable(format!(
                    "cannot read codex features: {}",
                    failure_text(&out)
                ));
            }
            Err(e) => return Availability::Unavailable(format!("cannot read codex features: {e}")),
        };
        let listing = String::from_utf8_lossy(&out.stdout);
        let enabled = |name: &str| {
            listing
                .lines()
                .find_map(|line| {
                    let mut cols = line.split_whitespace();
                    if cols.next() != Some(name) {
                        return None;
                    }
                    // Only an exact `false` counts as off; any other value is
                    // a layout raccoon does not know and is treated as unknown.
                    match cols.last() {
                        Some("false") => Some(Some(false)),
                        Some("true") => Some(Some(true)),
                        _ => Some(None),
                    }
                })
                .flatten()
        };
        let mut still_on = Vec::new();
        for feature in CODEX_EXEC_FEATURES {
            match enabled(feature) {
                Some(false) => {}
                Some(true) => still_on.push(*feature),
                // Unknown layout or a renamed feature: do not guess.
                None => {
                    return Availability::Unavailable(format!(
                        "cannot confirm that codex feature `{feature}` is off"
                    ));
                }
            }
        }
        if still_on.is_empty() {
            Availability::Available
        } else {
            Availability::Unavailable(format!(
                "this codex version keeps command execution on ({}) even when raccoon disables it, so a crafted file name could make it read your files; use claude or apple-fm",
                still_on.join(", ")
            ))
        }
    }
}

impl Advisor for CodexCli {
    fn name(&self) -> &'static str {
        "codex"
    }

    fn provider(&self) -> &'static str {
        "OpenAI"
    }

    fn remote(&self) -> bool {
        true
    }

    fn max_items(&self) -> usize {
        MAX_ITEMS
    }

    fn availability(&self) -> Availability {
        match availability(&self.program) {
            Availability::Available => self.exec_lockdown(),
            unavailable @ Availability::Unavailable(_) => unavailable,
        }
    }

    fn quick_availability(&self) -> Availability {
        availability(&self.program)
    }

    fn ask(&self, instructions: &str, items: &str, cancel: &AtomicBool) -> Result<String, AiError> {
        // Checked here too, so a caller that skips `availability` cannot
        // reach a codex that can still run commands.
        if let Availability::Unavailable(reason) = self.exec_lockdown() {
            return Err(AiError::Unavailable {
                backend: self.name(),
                reason,
            });
        }
        let dir = scratch(self.name())?;
        let schema = dir.path().join("schema.json");
        let answer = dir.path().join("answer.json");
        std::fs::write(&schema, response_schema().to_string()).map_err(|e| AiError::Backend {
            backend: self.name(),
            message: e.to_string(),
        })?;
        let mut args: Vec<OsString> = [
            "exec",
            "--json",
            "--sandbox",
            "read-only",
            "--skip-git-repo-check",
            "--ephemeral",
            "--ignore-user-config",
            "--ignore-rules",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        for feature in CODEX_DISABLED_FEATURES {
            args.extend([OsString::from("--disable"), OsString::from(feature)]);
        }
        args.extend([OsString::from("--output-schema"), schema.into_os_string()]);
        args.extend([OsString::from("-o"), answer.clone().into_os_string()]);
        if let Some(model) = &self.model {
            args.extend([OsString::from("-m"), OsString::from(model)]);
        }
        args.push(OsString::from("-"));
        let out = run_any_status(&Run {
            backend: self.name(),
            program: &self.program,
            args,
            stdin: prompt(instructions, items),
            cwd: dir.path(),
            timeout: self.timeout,
            cancel,
            hint: HINT,
        })?;
        // After the fact: what a command read has already reached the
        // provider. This only keeps raccoon from trusting such an answer;
        // the lockdown above is what is meant to prevent the command. It
        // runs before the exit status is looked at, so a failed run that
        // used a tool is reported as refused, and no raw event (which could
        // hold a command's output) becomes the error text.
        let failed = |message: String| AiError::Backend {
            backend: self.name(),
            message: format!("{message} ({HINT})"),
        };
        match codex_run(&out.stdout) {
            Ok(CodexRun::Answered) if out.status.success() => {}
            Ok(CodexRun::Failed(reason)) => return Err(failed(reason)),
            Ok(CodexRun::Answered) => {
                return Err(failed(format!("codex exited with {}", out.status)));
            }
            // A failed run with no log at all is a plain failure: nothing
            // suggests a tool ran.
            Err(_) if !out.status.success() && out.stdout.trim_ascii().is_empty() => {
                return Err(failed(format!("codex exited with {}", out.status)));
            }
            Err(message) => {
                return Err(AiError::Refused {
                    backend: self.name(),
                    message: format!("{message} while answering"),
                });
            }
        }
        std::fs::read_to_string(&answer).map_err(|_| AiError::BadAnswer {
            backend: self.name(),
            message: "codex finished without writing an answer".to_owned(),
        })
    }
}

#[cfg(test)]
mod adapter_tests {
    use super::*;

    fn fixture(body: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mock");
        std::fs::write(&path, format!("#!/bin/sh\nset -eu\n{body}")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        (dir, path)
    }

    #[test]
    fn gemini_blocks_tools_and_escapes_path_expansion() {
        let (_dir, program) = fixture(
            r#"
            test "$GEMINI_CLI_HOME" -ef .
            test "$GEMINI_CLI_TRUST_WORKSPACE" = true
            test -f .gemini/settings.json
            test "$3 $4 $5 $6" = '--approval-mode plan --admin-policy deny-tools.toml'
            grep -q 'decision = "deny"' deny-tools.toml
            payload=$(cat)
            case "$payload" in *'\u0040private'*) ;; *) exit 1 ;; esac
            printf '%s' '{"response":"{\"suggestions\":[]}"}'
        "#,
        );
        let mut adapter = CliAdapter::builtin(AdapterKind::Gemini, None);
        adapter.program = program;
        let result = adapter
            .ask("Test", r#"["@private"]"#, &AtomicBool::new(false))
            .unwrap();
        assert_eq!(result, r#"{"suggestions":[]}"#);
    }

    #[test]
    fn pi_uses_an_isolated_non_persistent_tool_free_session() {
        let (_dir, program) = fixture(
            r#"
            test "$PI_CODING_AGENT_DIR" -ef .
            test "$1 $2 $3 $4" = '--print --no-session --no-tools --no-extensions'
            test "$8 $9 ${10}" = '--no-context-files --model test/model'
            cat >/dev/null
            printf '%s' '{"suggestions":[]}'
        "#,
        );
        let mut adapter = CliAdapter::builtin(AdapterKind::Pi, Some("test/model"));
        adapter.program = program;
        assert_eq!(
            adapter.ask("Test", "[]", &AtomicBool::new(false)).unwrap(),
            r#"{"suggestions":[]}"#
        );
    }

    #[test]
    fn configured_adapter_uses_literal_arguments_and_stdin() {
        let (_dir, program) = fixture(
            r#"
            test "$1" = 'two words; literal'
            grep -q 'Items (JSON):'
            printf '%s' '{"suggestions":[]}'
        "#,
        );
        let input = format!(
            "[ai]\nbackend = 'fixture'\n[ai.adapters.fixture]\nprogram = {:?}\nargs = ['two words; literal']",
            program.to_str().unwrap(),
        );
        let config = raccoon_core::Config::parse(&input).unwrap();
        let advisor = crate::advisor_for(&config.ai, None).unwrap();
        assert!(advisor.remote());
        assert_eq!(
            advisor.ask("Test", "[]", &AtomicBool::new(false)).unwrap(),
            r#"{"suggestions":[]}"#
        );
    }
}
