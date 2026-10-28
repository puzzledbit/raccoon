# raccoon

Fast disk cleanup for developers, safe for humans and AI agents.

raccoon finds reclaimable space (build artifacts, package manager and tool caches, model downloads), labels each item with a risk class, and only removes what your policy allows. It is a single Rust binary for macOS and Linux.

> Status: early development (milestone 1: core engine and CLI). The TUI, AI suggestions, MCP server and web UI are in progress.

## Quick start

```sh
cargo install --path crates/raccoon-cli

raccoon scan                 # what can be cleaned, and what the policy would do
raccoon plan                 # write a plan with the items the policy allows without asking
raccoon apply <plan.json>    # review and apply it
raccoon restore              # put trashed items back
```

`--json` on any command prints a machine-readable `raccoon.v1` document; see [docs/cli-json.md](docs/cli-json.md).

## Safety model

- **Risk classes.** Every rule is `regenerable` (rebuilt automatically), `redownloadable` (needs a fetch or long rebuild), or `review` (may hold your data).
- **Policy.** The `auto` profile removes regenerable items without asking and asks for the rest. The `ask` profile asks for everything. The `per-directory` profile asks once per directory and remembers the answer. `raccoon policy explain PATH` shows every step of a decision.
- **Hard protections** cannot be overridden: the home directory and its ancestors, system locations, credentials (`~/.ssh`, keychains, cloud CLIs), iCloud and cloud-storage folders, mail and messages, media libraries, symlinks, mount points, and build directories that contain git-tracked files or a nested git repository.
- **Agents get less authority than you.** Anything without an interactive terminal (or run with `--as-agent`) can remove only `auto` items. Everything else goes to `raccoon pending`, where only a human at a terminal can approve or reject it. Remembered answers (`raccoon policy remember`) are human-only too.
- **Re-validated at apply time.** Each plan item is re-matched against its rule, checked against the protections, compared with the directory identity recorded at scan time, and re-decided under the current policy. Plans are hash-sealed.
- **Reversible by default.** Regenerable items are deleted; everything else goes to the system trash, and `raccoon restore` brings it back. Every operation is journaled (`raccoon history`).

Scanning never reads file contents and never descends into cloud-only (iCloud "dataless") directories. `~/Pictures`, `~/Movies` and `~/Music` are skipped unless you pass them as roots.

## Configuration

`raccoon policy init` writes a commented `~/.config/raccoon/config.toml`. State (journal, plans, pending queue) lives in `~/.local/state/raccoon`. Both respect `XDG_CONFIG_HOME` / `XDG_STATE_HOME`. `RACCOON_HOME` points raccoon at a different home directory and sends trashed items to a private trash there instead of the system trash.

See [SECURITY.md](SECURITY.md) for the threat model and accepted residual risks.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
