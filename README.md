# raccoon

Fast disk cleanup for developers, safe for humans and AI agents.

raccoon finds reclaimable space (build artifacts, package manager and tool caches, model downloads), labels each item with a risk class, and only removes what your policy allows. It is a single Rust binary for macOS and Linux.

> Status: early development. Done: core engine, CLI, terminal UI, AI suggestions, MCP server. In progress: web UI.

## Quick start

```sh
cargo install --path crates/raccoon-cli

raccoon                      # interactive terminal UI

raccoon scan                 # what can be cleaned, and what the policy would do
raccoon plan                 # write a plan with the items the policy allows without asking
raccoon apply <plan.json>    # review and apply it
raccoon restore              # put trashed items back
```

`--json` on any command prints a machine-readable `raccoon.v1` document; see [docs/cli-json.md](docs/cli-json.md).

## Terminal UI

Run `raccoon` (or `raccoon tui [ROOTS…]`) in a terminal. It has four views, switched with `1`–`4`:

- **Clean**: categories, items and a details pane that explains each decision. `space` selects, `a` selects every `auto` item, and `d` removes the selection (or the highlighted item). The confirmation groups items by "delete permanently" and "move to Trash", shows the total, and is accepted only by a plain `y` typed after it appears; keys typed earlier and pasted text are ignored.
- **Explore**: browse directories by size, read-only.
- **Pending**: approve (`d`) or reject (`x`) items that agents queued.
- **History**: past operations and the items they touched; `u` puts trashed items back.

Press `?` for all keys. The TUI always acts as a human, so it only starts on an interactive terminal. Colors are decoration only: every risk and action is also written out, and `NO_COLOR` is respected.

## AI suggestions

`raccoon suggest` (or `s` in the TUI) asks a model which items look safe to clean. Suggestions are advice only: they never change what the policy allows, and nothing is removed until you remove it.

| Backend | Where it runs | Setup |
|---|---|---|
| `apple-fm` (default via `auto`) | On your Mac (Apple Intelligence, macOS 26+) | Turn on Apple Intelligence |
| `claude` | Anthropic, through your Claude Code login | `claude` on PATH; set `ai.backend = "claude"` |
| `codex` | OpenAI, through your Codex login | `codex` on PATH; set `ai.backend = "codex"`. Refused while codex keeps command execution on (true of codex-cli 0.164.0) |

`auto` never picks a remote backend. Models see metadata only: the path (relative to home; the last two folder names with `ai.send_paths = "basename-only"` and for anything outside home), rule, risk, size, file count, age and git status, never file contents. Claude runs with every tool, MCP server and plugin disabled. Codex runs in a read-only sandbox with your Codex config ignored and its shell, apps, plugins, hooks and agent features switched off; raccoon refuses codex if it reports command execution still on after that (codex-cli 0.164.0 does, so it is refused for now). Both run from an empty temporary directory and can be cancelled with Esc in the TUI. The TUI asks before sending anything. Agents (no terminal) may use a remote backend only when your config selects it; `--backend claude` on an agent's command line is refused. Pick cheaper models with `ai.claude_model` / `ai.codex_model`.

On-device suggestions need an Apple silicon Mac with macOS 26 and Apple Intelligence. The default build has only been verified on macOS 26; for older Macs, build with `cargo install --path crates/raccoon-cli --no-default-features` (no Apple-framework dependency, other backends still work).

The on-device model is private and free but often wrong, so its answers are labelled **experimental**: confidence is hidden, and it can never call a `review`-risk item "clean". When the item list is narrow (under 90 columns, e.g. an 80- or 120-column terminal) the TUI shows risks as regen/redown/review and AI verdicts as c/k/r; the details pane spells them out.

## For AI agents (MCP)

`raccoon mcp` is an MCP server on stdin/stdout. Every call has agent authority: agents can scan, ask for advice, plan and apply, but only `auto` items are removed. Everything else is queued for you, and there is no tool to approve, reject or restore.

```bash
claude mcp add --scope user raccoon -- raccoon mcp
```

```bash
codex mcp add raccoon -- raccoon mcp
```

| Tool | What it does |
|---|---|
| `scan` | Finds candidates and the policy's action for each (`auto`, `ask`, `never`) |
| `list_rules` | The cleanup rules |
| `explore` | Largest entries of a folder (read-only) |
| `suggest` | Advice from the backend set in `ai.backend`; agents cannot pick another |
| `create_plan` | A plan from the last scan (`auto`, `all` or ids); apply it within 10 minutes |
| `apply_plan` | Applies a plan made in this session, once; `dry_run` previews it. Scan again before the next plan |
| `list_pending` | Items waiting for you |
| `explain_policy` | Why a folder is `auto`, `ask` or `never` |
| `history` | Past operations |

Results are the same `raccoon.v1` documents `raccoon --json` prints, and each tool declares their JSON Schema ([crates/raccoon-core/schemas/raccoon.v1.schema.json](crates/raccoon-core/schemas/raccoon.v1.schema.json)). When an agent's apply queues items, it gets `next.human_command` (`raccoon pending approve …`) to pass on to you; `raccoon pending` shows what is waiting before you approve. The journal records the agent by the name its client reports, e.g. `agent:claude-code`.

## Safety model

- **Risk classes.** Every rule is `regenerable` (rebuilt automatically), `redownloadable` (needs a fetch or long rebuild), or `review` (may hold your data).
- **Policy.** The `auto` profile removes regenerable items without asking and asks for the rest. The `ask` profile asks for everything. The `per-directory` profile asks once per directory and remembers the answer. `raccoon policy explain PATH` shows every step of a decision.
- **Hard protections** cannot be overridden: the home directory and its ancestors, system locations, credentials (`~/.ssh`, keychains, cloud CLIs), iCloud and cloud-storage folders, mail and messages, media libraries, symlinks, mount points, and build directories that contain git-tracked files or a nested git repository.
- **Agents get less authority than you.** The MCP server, and anything without an interactive terminal (or run with `--as-agent`), can remove only `auto` items. Everything else goes to `raccoon pending`, where only a human at a terminal can approve or reject it. Remembered answers (`raccoon policy remember`) and `raccoon restore` are human-only too.
- **Re-validated at apply time.** Each plan item is re-matched against its rule, checked against the protections, compared with the directory identity recorded at scan time, and re-decided under the current policy. Plans are hash-sealed.
- **Reversible by default.** Regenerable items are deleted; everything else goes to the system trash, and `raccoon restore` brings it back. Every operation is journaled (`raccoon history`).

Scanning never reads file contents and never descends into cloud-only (iCloud "dataless") directories. `~/Pictures`, `~/Movies` and `~/Music` are skipped unless you pass them as roots.

## Configuration

`raccoon policy init` writes a commented `~/.config/raccoon/config.toml`. State (journal, plans, pending queue) lives in `~/.local/state/raccoon`. Both respect `XDG_CONFIG_HOME` / `XDG_STATE_HOME`. `RACCOON_HOME` points raccoon at a different home directory and sends trashed items to a private trash there instead of the system trash.

See [SECURITY.md](SECURITY.md) for the threat model and accepted residual risks.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
