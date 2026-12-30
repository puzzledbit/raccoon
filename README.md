# raccoon

See what takes up disk space and what Raccoon would delete before you clean.

[![macOS and Linux](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-31537d)](#install)
[![Rust 1.89 or newer](https://img.shields.io/badge/Rust-1.89%2B-8e4f34)](#install)
[![GitHub releases](https://img.shields.io/badge/GitHub-Releases-44546f)](https://github.com/puzzledbit/raccoon/releases)

Raccoon helps you review large personal files and reclaim space from caches, build artifacts, and model downloads. It groups videos, images, audio, installers, archives, documents, disk images, and other large files by category. Each item has a risk label and shows what your policy allows. It runs on macOS and Linux.

Licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option. See [Contributing](CONTRIBUTING.md) and [Security](SECURITY.md).

## Demo

![Raccoon dashboard with folder choice, disk figures, and general file categories](docs/media/release-03/dashboard.jpg)

![Reviewing generated documents, installers, archives, videos, and screenshots](docs/media/release-03/clean.jpg)

These captures use generated files in an isolated home. Disk capacity is read from the real filesystem; discovered file totals describe only the fixture. The [earlier terminal walkthrough](docs/media/raccoon-demo.gif) shows synthetic developer projects and a local AI demo adapter.

## Install

Raccoon v0.3.0 is available through [GitHub Releases](https://github.com/puzzledbit/raccoon/releases/tag/v0.3.0) and the Homebrew tap below. Downloads include CLI archives, Linux desktop archives, Debian packages, source and checksums. No Apple Developer account or notarization is used. The [distribution guide](docs/distribution.md) covers installation, verification and tested platforms.

### Homebrew

For the published v0.3.0 release and [Raccoon tap](https://github.com/puzzledbit/homebrew-tap):

```sh
brew tap puzzledbit/tap
brew install puzzledbit/tap/raccoon
raccoon --version
```

Homebrew builds the pinned v0.3.0 release source and installs Rust as a build dependency. The formula includes the CLI, terminal UI and browser UI without experimental on-device AI or the macOS 26 SDK requirement. Run `raccoon` for the terminal UI or `raccoon web` for the browser dashboard.

### Build from source

To build from source, install Rust 1.89 or newer, check out the release tag, and run from the repository root:

```bash
cargo install --locked --path crates/raccoon-cli --no-default-features --features web
```

Add `~/.cargo/bin` to your `PATH` if your shell cannot find `raccoon`.

This command includes the CLI, terminal UI and browser UI without requiring the macOS 26 SDK. The default feature set additionally includes experimental on-device AI on Apple silicon and requires that SDK to build. To enable it, omit `--no-default-features --features web`. `--no-default-features` alone omits both on-device AI and the browser UI. Older macOS runtime compatibility remains subject to testing; a build's declared deployment target is not a verified support promise.

## Quick start

For the browser dashboard, run:

```sh
raccoon web
```

Choose Downloads or another folder, then select **Scan selected folder**. Review the files and proposed action before removing anything. Personal files go to Trash; **Undo** restores them. Moving a file to Trash still uses disk space. Caches marked for permanent deletion cannot be restored.

New to Raccoon? Follow the [first-use walkthrough](docs/user-testing.md) with generated files, or [share usability feedback](https://github.com/puzzledbit/raccoon/issues/new?template=usability_feedback.yml). Use the [bug report](https://github.com/puzzledbit/raccoon/issues/new?template=bug_report.yml) for a reproducible problem.

Start with a read-only look at the current folder:

```sh
raccoon explore .            # see what takes up space
raccoon scan .               # preview cleanup candidates
raccoon                      # open the interactive terminal UI
```

When you're ready to clean, create a plan for the current folder and review it before applying:

```sh
raccoon plan .
raccoon apply path/to/plan.json
```

Use `raccoon history` to inspect past operations and `raccoon restore` to recover items moved to Trash.

`--json` on any command prints a machine-readable `raccoon.v1` document; see [docs/cli-json.md](docs/cli-json.md).

## Safety model

- **Risk classes.** Every rule is `regenerable` (rebuilt automatically), `redownloadable` (needs a fetch or long rebuild), or `review` (may hold your data).
- **Policy.** The `auto` profile removes regenerable items without asking and asks for the rest. Anything modified in the last day (`policy.recent_window`) is always asked about, so a first `raccoon plan` right after a build can be empty. The `ask` profile asks for everything. The `per-directory` profile asks once per directory and remembers the answer. `raccoon policy explain PATH` shows every step of a decision.
- **Hard protections** cannot be overridden: the home directory and its ancestors, system locations, credentials (`~/.ssh`, keychains, cloud CLIs), iCloud and cloud-storage folders, mail and messages, media libraries, symlinks, mount points, and build directories that contain git-tracked files or a nested git repository (SwiftPM's own dependency clones in `.build/…/checkouts` excepted).
- **Agents get less authority than you.** The MCP server, and anything without an interactive terminal (or run with `--as-agent`), can remove only `auto` items. Everything else goes to `raccoon pending`, where only a human at a terminal can approve or reject it. Remembered answers (`raccoon policy remember`) and `raccoon restore` are human-only too.
- **Re-validated at apply time.** Each plan item is re-matched against its rule, checked against the protections, compared with the directory identity recorded at scan time, and re-decided under the current policy. Plans are hash-sealed.
- **Reversible by default.** Regenerable items are deleted; everything else goes to the system trash, and `raccoon restore` brings it back. Every operation is journaled (`raccoon history`).

**Groups.** Python's `__pycache__` folders come one per package, so a project or a virtualenv has dozens. raccoon shows those of one project (the nearest folder with `.git`, `pyproject.toml`, `setup.py`, `setup.cfg` or `pyvenv.cfg`) as one row, in `raccoon scan`, the TUI and the web UI. Use `raccoon scan --show-ids` to display item and group IDs in the text table. A group's ID (`g-…`) works wherever item IDs do, for example `raccoon plan --id g-…`; it selects every member the policy does not refuse. Each member is still checked, removed and journaled on its own, and `--json` lists every item with its `group`.

**General files.** Clean includes visible personal files inside your home, including Downloads, Desktop, Documents, Pictures, Movies, Music, and Videos. Recognized types start at 1 MiB of allocated space; unrecognized types appear under **Other large files** from 100 MiB. Categories include videos, images (including camera RAW), audio, installers (DMG, APK, PKG, EXE and others), archives, documents (including spreadsheets, presentations and ebooks), and disk/VM images. Large does not mean disposable: personal files always require human review and go to Trash, even if a remembered answer, policy override, or deletion setting requests otherwise. `a` / automatic selection leaves them unselected.

Scanning never reads personal file contents and never descends into cloud-only (iCloud "dataless") directories. General file discovery skips hidden files, application data, bundle/library internals, symlinks, and git-tracked files. Dedicated managed-data categories report whole units as described below. The scanner does not list individual files inside a matched cache, build artifact, or managed unit, so their space is not counted twice. Explicit scan roots limit the search; general files outside home remain excluded. Permission errors produce partial-scan warnings. Explore can inspect files of any size without marking them as cleanup candidates.

**More categories.** Backup copies (`.bak`, `.backup`, `.old`, `.orig`, and names ending in `~`), standalone logs/crash reports (`.log`, `.ips`, `.crash`, `.dmp`, `.core`), and unfinished downloads (`.part`, `.partial`, `.crdownload`, `.download`, `.filepart`) appear alongside the other personal files. Unfinished downloads must be unchanged for at least seven days; age alone does not prove a download is abandoned, so review it before removal. Regular files use Trash. Safari-style `.download` folders are reported whole and managed through the browser.

**Managed data is reported, not removed.** Clean also shows Applications, Games, Offline content, Phone backups, Photo libraries, Virtual machines, App leftovers, and application log folders as `protected` / `never`. Their details explain which app or OS tool to use. These rows cannot be selected or put in a removal plan, even with policy overrides. Their sizes describe disk usage and are included in the total found, not in an estimate of automatically reclaimable space. Bundle contents are counted once as a whole, not again as separate videos or images.

Discovery covers top-level macOS apps in `/Applications` and `~/Applications` (Linux: `~/Applications` and `/opt`), Steam game/download directories and Linux `~/Games`, common Podcasts/Audiobooks/Offline folders and Music/iTunes media, macOS MobileSync device backups, `.photoslibrary`/`.photolibrary` bundles, `.pvm`/`.vmwarevm`/`.utm` VM bundles, VirtualBox VM folders, and user-local Boxes/libvirt images. Steam shader caches have a separate **Game caches** category with the usual regenerable-cache policy. Discovery uses known locations; it is not a complete inventory of every launcher, streaming service, package manager, or external Steam library. Isolated homes never enumerate the host's applications.

**Capture and download filters.** In Clean or Explore, press `/` and use `kind:screenshots`, `kind:screen-recordings`, `kind:old-downloads`, or `kind:recent-downloads`. Combine them with path terms, `ext:png`, `min:100` (MiB), or `older:30d`. Screenshot/recording detection uses filename prefixes or Screenshots/Screen Recordings folders, not image/video contents. Download filters apply inside `~/Downloads`: old means last modified at least 30 days ago, recent means under 30 days. Modification time may differ from the actual download date. The web Clean view provides a quick-filter picker. CLI scans and plans accept the same syntax with `--filter 'kind:screenshots'`, and MCP `scan` accepts a `filter` string.

**Docker** keeps its data inside a VM disk or daemon-owned storage, so raccoon cannot clean it as files. `raccoon scan` without roots or `--rule` (in the CLI, MCP, and TUI Clean view) asks a local Docker daemon what `docker system df` reports and shows how much `docker system prune` could free at most (it keeps volumes). raccoon only reads Docker's usage; whether to prune is your call. In TUI Clean, press `D` to inspect Docker usage separately from file cleanup. A remote daemon (`DOCKER_HOST` or a docker context on another machine) is not asked.

**Explore from the CLI.** `raccoon explore ~/Library` lists that folder's largest entries. Add `--depth 2` to see one level inside the displayed directories. Depth defaults to 1 and accepts values through 5. With deeper text output, `--limit` applies per directory, and expansion stops at 64 descendant listings or 1,000 rows. Deeper walks can take longer. JSON output supports depth 1.

Use `raccoon explore ~/Library --files-only --limit 25` to rank individual regular files across all descendants by allocated size. The limit applies to the entire list. Add `--depth 1` for files directly inside the folder, or use another depth to bound the search. Files-only output also supports JSON. Symlinks and other mounted filesystems are skipped. Hard-linked paths can each appear in the results.

**Saved Explore scans.** Run `raccoon snapshot save ~/Library --output before.json` to save a private, read-only baseline. Use `raccoon snapshot show before.json` to reopen it. Capture the same root and depth into `after.json`, then run `raccoon snapshot diff before.json after.json` to see growth and shrinkage.

**Duplicate files.** Run `raccoon duplicates ~/Downloads --min-size 10MiB` to find byte-identical files. Duplicate discovery reads the contents of regular files in the chosen folder. It counts hard-linked copies of the same file once, labels partial results, and reports extra allocated space as an estimate. Shared blocks can reduce actual savings.

**App leftovers on macOS.** Before uninstalling an app, run `raccoon leftovers record /Applications/Example.app --output example.json`. The command also saves a private ownership record in Raccoon's state. After the bundle is removed, Clean can show exact bundle-ID cache/log paths under **App leftovers**; it does not guess from app names or scan file contents to establish ownership. Run `raccoon leftovers report example.json` for the standalone report. Both views are read-only, and another installation of the app may still use those files. Scanning reads ownership records but never creates them.

**Speed.** On an M2 Max, a full walk of 200,000 files took 1.05 (`scan`) to 1.14 (`explore`) times as long as `dua` by median; see [docs/benchmark.md](docs/benchmark.md).

## Terminal UI

Run `raccoon` (or `raccoon tui [ROOTS…]`) in a terminal. It has five views, switched with `1`–`5`:

- **Clean**: categories, items and a details pane that explains each decision. `space` selects (on a group row, all of its items), `enter` lists or hides a group's items, `a` selects every `auto` item, and `d` removes the selection (or the highlighted item). The confirmation groups items by "delete permanently" and "move to Trash", shows the total, and is accepted only by a plain `y` typed after it appears; keys typed earlier and pasted text are ignored.
- **Explore**: browse directories by size, read-only. Enter opens a directory, Backspace returns to its parent, and `r` remeasures the current folder. Press `f` to show its largest individual files recursively, then `f` or Backspace to return to directory browsing. Use `/` to filter by path, `min:100` (MiB), `older:30d`, or `ext:zip`. Press `o` to cycle size, modification time, and name. Press `i` for details, `y` to copy the path, `v` to reveal it in the file manager, or `p` to jump to a file’s parent from Files only. Press `:` to jump to a path or pick a recent or pinned folder, and `P` to pin the current folder. Press `V` for the current filesystem’s capacity, used, and available space. Listings are cached for the session, and Explore preloads some nearby folders in the background. Cached sizes reflect the last measurement.
- **Pending**: approve (`d`) or reject (`x`) items that agents queued.
- **History**: past operations and the items they touched. Press `u` to put trashed items back, `d` to remove the selected operation from History, or `D` to clear all History. Clearing or removing history leaves Trash untouched. Raccoon can no longer restore forgotten removals.
- **Duplicates**: press `r` to scan the current Explore folder for exact duplicates, or Escape to cancel. Use `y` to copy a path or `v` to reveal it.

Use Shift+Up/Down to extend the selection, `S` to review it, and `I` to toggle details. Set `RACCOON_MOUSE=1` for wheel scrolling and tab clicks. Press `?` for all keys and `/` within Help to search. In Pending and History, `/` filters the list and Escape clears the filter. The TUI always acts as a human, so it only starts on an interactive terminal. Colors are decoration only: every risk and action is also written out, and `NO_COLOR` is respected.

In Clean, `i` opens the full absolute path with scrolling and `y` copies it. In Duplicates, highlight a copy to see its modification time, press Space to mark the one to keep, and press `e` to copy the other paths from reviewed groups as a JSON list. Duplicate review is read-only. If a scan reports partial coverage, choose a smaller folder in Explore and scan again.

### TUI styling

Create `~/.config/raccoon/config.yaml` (or `$XDG_CONFIG_HOME/raccoon/config.yaml`) and restart Raccoon:

```yaml
gui:
  colorScheme: catppuccin-mocha
  theme:
    activeBorderColor: ['#89b4fa', bold]
    inactiveBorderColor: ['#a6adc8']
    optionsTextColor: ['#94e2d5', bold]
    selectedLineBgColor: ['#313244']
```

Presets are `terminal` (default), `light`, `dark`, `catppuccin-mocha`, `catppuccin-latte`, and `dracula`. The named palettes are adapted from [Catppuccin](https://catppuccin.com/palette/) and [Dracula](https://draculatheme.com/spec), both listed on [TerminalColors](https://terminalcolors.com/). Choose a preset on its own or override individual fields under `gui.theme`. Other fields are `foregroundColor`, `backgroundColor`, `selectedLineFgColor`, `safeColor`, `cautionColor`, `reviewColor`, and `dangerColor`. Attribute lists accept ANSI color names, quoted `'#RRGGBB'`, `default`, and modifiers such as `bold`, `dim`, `reverse`, and `underline`.

`RACCOON_THEME` overrides the YAML preset. `NO_COLOR` disables all theme colors. The cleanup policy and AI settings still live in `config.toml`.

Set `RACCOON_KEYS='up=[,down=],refresh=.,filter=;'` to override view shortcuts. Supported actions are `up`, `down`, `refresh`, `filter`, `sort`, and `details`. Choose distinct keys from `- = [ ] ; . '`. The arrow keys still navigate, and dialogs keep their own bindings.

## Web UI

`raccoon web` opens a Home dashboard plus Clean, Explore, Duplicates, Preferences, Pending and History. Explore has a **Files only** checkbox for recursive file ranking. It listens on 127.0.0.1 only, on a free port, and opens a link that contains a token that works until the server stops (`--no-open` prints the link instead). The page acts as you, with the same policy and a confirmation for anything that removes files. It starts only from an interactive terminal, and stops after 30 minutes without use (change with `--idle-minutes`) or on Ctrl-C; run it again for a new link. `--no-default-features` builds without it (and without on-device AI).

**Home** reads capacity, used space and available space from your home filesystem. Ready to clean, Needs review, and Managed in another app are separate allocation estimates from discovered items. Select a category to review its files. The map is not a full-disk inventory. Permission problems are marked as partial coverage. Cleanup reports separate permanently deleted allocation, allocation moved to Trash, and the observed change in available space on the home volume. Moving to Trash still uses space; shared blocks, snapshots, other volumes and concurrent activity affect actual savings.

**Guided review** walks through old downloads, screenshots, screen recordings or large files. A space goal helps review the largest files, without promising immediate savings or automatically selecting personal files. Preview explicitly opens supported images, videos, audio or PDFs in the local OS viewer. Keep this time skips a file for the current review; Keep persists, Ignore folder covers its descendants, and Snooze lasts 30 days or until the file changes. Manage these choices in Preferences. They apply to old plans too. Managed-data rows offer a file-manager action and retain the owning-app guidance. After a Trash operation, **Undo** restores that operation; History remains available later. Permanent deletions cannot be undone.

**Duplicate cleanup** requires an explicit content-reading scan of a folder inside home. Choose a keeper and review the copies before confirming Trash. Contents are compared again before removal, through the existing policy, protection, identity, journal and restore checks. Browser duplicate discovery starts at 1 MiB and stops at 25,000 files or 8 GiB of reads, with partial coverage reported. Hard links are excluded. The TUI also supports reviewed duplicate removal: mark a keeper with Space, then press `d` in its group.

**Growth and alerts.** Complete scans save up to 60 private metadata baselines. Home compares only matching scan coverage and shows changes in discovered allocation, not whole-disk growth. Per-path comparisons retain the largest 1,000 items; a missing entry in a limited sample is not treated as a deletion. Optional low-space alerts and review reminders appear while Raccoon is open and never remove files. Preferences stores their thresholds; no background service or remote notification is installed.

**Archive to a drive.** Select personal files in Clean, choose an existing destination folder, then copy and verify. A private manifest records the original and copy identities. Originals stay untouched during this step. A separate confirmation offers to move originals to Trash; every copy is verified again. Failed copying or verification leaves originals in place, though partial destination copies may remain. Same-filesystem destinations are labeled because they do not recover space on that filesystem. Keep the archive drive connected during verification and removal.

Archive copies preserve modification times and extended attributes; macOS uses its native metadata copy API, including resource forks. Cleanup verifies extended attributes as well as file data. Different tags or security metadata prevent duplicate/archive removal. Extended metadata verification is limited to 16 MiB per file; larger metadata or unsupported destination attributes cause a refusal, with originals kept.

**Desktop entry.** An installed CLI can run `raccoon web` from a terminal, or `raccoon desktop` for the browser experience after a native confirmation (macOS dialog; Linux requires Zenity). CLI releases are packaged with `python3 scripts/package-cli.py`; the browser features remain available. `scripts/package-desktop.py` is separate: on macOS it creates only local **Raccoon Preview.app** or fixture-bound **Raccoon QA.app** builds with ad-hoc signatures, with no Apple account, certificate or notarization workflow. These app bundles are excluded from public CLI downloads. Linux desktop archives include an installer that copies the executable to `~/.local/bin` and writes a stable app-menu entry; the extracted folder can then be removed. See the [distribution guide](docs/distribution.md). Preferences links to releases for manual updates; nothing is installed automatically. In the TUI, press `0` for the overview, `p` for Preview, `K` for Keep, or `z` for Snooze.

The desktop/web Home view starts with a folder choice and waits for **Scan selected folder**. Downloads is the initial choice; broader discovery is explicit. Copy and duplicate jobs show progress, allow cancellation, and keep working while you use another view. Cancellation keeps originals and may leave partial destination copies.

## AI suggestions

`raccoon suggest` (or `s` in the TUI) asks a model which items look safe to clean. Suggestions are advice only: they never change what the policy allows, and nothing is removed until you remove it.

| Backend | Where it runs | Setup |
|---|---|---|
| `apple-fm` (default via `auto`) | On your Mac (Apple Intelligence, macOS 26+) | Turn on Apple Intelligence |
| `claude` | Anthropic, through your Claude Code login | `claude` on PATH; set `ai.backend = "claude"` |
| `codex` | OpenAI, through your Codex login | `codex` on PATH; set `ai.backend = "codex"`. Refused while codex keeps command execution on (true of codex-cli 0.164.0) |
| `gemini` | Google, through Gemini CLI | `gemini` on PATH and `GEMINI_API_KEY` in the environment |
| `pi` | The provider selected by Pi | `pi` on PATH and the provider's API key in the environment. Use `ai.pi_model` to select a model, such as a `provider/model` ID. |

Use `raccoon suggest --backend gemini` or `raccoon suggest --backend pi` in a terminal for a one-off run. Set `ai.backend` in the config to use the backend from the TUI. Gemini and Pi use temporary profiles, so provide credentials through your environment. `ai.gemini_model` optionally selects the Gemini model.

To add another CLI, configure a trusted wrapper in your local config:

```toml
[ai]
backend = "my-model"

[ai.adapters.my-model]
program = "/absolute/path/to/my-model-wrapper"
args = ["--quiet"]
```

The wrapper reads a text prompt with the response schema and item metadata from stdin, then writes a single JSON response to stdout. It runs with your user permissions, in a temporary working directory, with the configured arguments passed literally. Configure only wrappers you trust to handle the metadata and disable any tools you do not want them to run. Custom adapters follow the same consent rules as remote providers.

`auto` never picks a remote backend. Models see metadata only: the path (relative to home; the last two folder names with `ai.send_paths = "basename-only"` and for anything outside home), rule, risk, size, file count, age and git status, never file contents. Claude runs with every tool, MCP server and plugin disabled; codex runs in a read-only sandbox with its tools switched off, and is refused while it reports command execution still on. Both run from an empty temporary directory and can be cancelled with Esc in the TUI. The TUI asks before sending anything. Agents (no terminal) may use a remote backend only when your config selects it; `--backend claude` on an agent's command line is refused. Pick cheaper models with `ai.claude_model` / `ai.codex_model`.

On-device suggestions need an Apple silicon Mac with macOS 26 and Apple Intelligence; see Install for building without them.

The on-device model is private and free but often wrong, so its answers are labelled **experimental**: confidence is hidden, and it can never call a `review`-risk item "clean". When the item list is narrow (under 90 columns, e.g. an 80- or 120-column terminal) the TUI shows risks as regen/redown/review and AI verdicts as c/k/r; the details pane spells them out.

## For AI agents (MCP)

`raccoon mcp` is an MCP server on stdin/stdout. Every call has agent authority: agents can scan, ask for advice, plan and apply, but only `auto` items are removed. Everything else is queued for you, and there is no tool to approve, reject or restore.

These limits hold for what the agent does through raccoon's MCP tools. An agent that also has a shell (Claude Code and Codex usually do) can run `raccoon` itself, edit raccoon's config, or delete files directly; raccoon cannot stop that. Use your agent's own permission settings to keep it to the MCP tools if that matters to you.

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
| `explore` | Largest entries of a folder, or recursive regular files with `files_only: true` (read-only) |
| `suggest` | Advice from the backend set in `ai.backend`; agents cannot pick another |
| `create_plan` | A plan from the last scan (`auto`, `all` or ids); apply it within 10 minutes |
| `apply_plan` | Applies a plan made in this session, once (a failed apply can be retried; a second call while one runs gets `plan_busy`); `dry_run` previews it, including the approval command a real run would hand to the user. Scan again before the next plan |
| `list_pending` | Items waiting for you |
| `explain_policy` | Why a folder is `auto`, `ask` or `never` |
| `history` | Past operations |

Results are the same `raccoon.v1` documents `raccoon --json` prints, and each tool declares their JSON Schema ([crates/raccoon-core/schemas/raccoon.v1.schema.json](crates/raccoon-core/schemas/raccoon.v1.schema.json)). When an agent's apply queues items, it gets `next.human_command` (`raccoon pending approve …`) to pass on to you; `raccoon pending` shows what is waiting before you approve. The journal records the agent by the name its client reports, e.g. `agent:claude-code`.

## Configuration

`raccoon policy init` writes a commented `~/.config/raccoon/config.toml`. State (journal, plans, pending queue) lives in `~/.local/state/raccoon`. Both respect `XDG_CONFIG_HOME` / `XDG_STATE_HOME`. `RACCOON_HOME` points raccoon at a different home directory and sends trashed items to a private trash there instead of the system trash.

See [SECURITY.md](SECURITY.md) for the threat model and accepted residual risks, and [CONTRIBUTING.md](CONTRIBUTING.md) to build, test and change raccoon.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
