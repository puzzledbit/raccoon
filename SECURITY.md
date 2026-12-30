# Security model

raccoon deletes files, so its main job is to not delete the wrong ones. This file covers what it defends against and what it doesn't.

## Guarantees

These are enforced by the binary, not by documentation or prompts. Each has tests.

1. **Hard protections** that no config, remembered answer, AI suggestion or agent can override:
   - the home directory and its ancestors;
   - system locations;
   - credentials: `~/.ssh`, `~/.gnupg`, keychains, cloud CLI configs;
   - iCloud and cloud-storage folders;
   - mail and messages;
   - media libraries;
   - raccoon's own state;
   - symlinks, and paths that go through a symlink;
   - build directories that contain git-tracked files or a nested git repository (except the dependency clones the Swift package manager and Xcode keep in a `.build` folder, exactly at `…/checkouts/<package>/.git`);
   - anything that contains a mount point.

   Restore only moves items back from a canonical trash location (`~/.Trash`, a volume's `.Trashes`, or raccoon's private trash); journal paths with `..` are refused. The destination must still be a location raccoon cleans (its rule matches and it passes the protections), so a forged journal entry cannot place a file elsewhere.

   Items whose contents could not be fully inspected (unreadable, or iCloud cloud-only) always need a human.

   Managed-data inventory rules (applications, games, offline content, phone backups, photo libraries, virtual machines, recorded app leftovers, application log folders and unfinished download bundles) are report-only. They are forced to `protected`, cannot be selected for removal, and are refused again at apply and restore even if a plan's risk/category was edited. Their metadata sizes can be shown inside protected locations; this does not grant removal authority. Standalone unfinished download files must remain unchanged for seven days before they can be reviewed for Trash. Ownership records are bounded, validated Raccoon state created only by an explicit `leftovers record` command; scans never create records or guess ownership from app names.

   In Documents, Desktop, Downloads and the media folders, rule-matched build artifacts and individually classified regular personal files can be removed. The personal folders themselves remain protected. General file rules exclude hidden/application data and bundles, always require human approval, and always use Trash regardless of deletion settings or remembered answers. Git-tracked files remain protected. General files outside home are excluded.
2. **Agents get less authority than a human.** A caller without an interactive terminal is an agent. So is anything using `--as-agent` or a plan piped on stdin. An agent can remove only items whose policy action is `auto`. Approving or rejecting queued items, recording remembered answers, and restoring from the trash need a human. The check is in the core library (`Session`), so every frontend inherits it.
   The TUI accepts a removal only on a plain `y` typed after the confirmation appears: keys typed before it, modifier combinations and pasted text cannot confirm.

   The web UI (`raccoon web`) acts as the human and starts only from an interactive terminal. Desktop entry instead requires a native OS confirmation before starting the same server. A caller able to fake terminal or desktop input can impersonate a human; see "Shell-capable agents". It listens on 127.0.0.1 only. Every API request needs a 256-bit random token sent as `Authorization: Bearer`, never in a cookie, so the browser never adds it on its own (no CSRF); the token is compared in constant time. The `Host` header must name this server on loopback (no DNS rebinding), a present `Origin` must be this server, there are no CORS headers, and changes are POST with a JSON body, which an HTML form cannot send. The page is compiled into the binary, loads nothing from elsewhere (CSP `default-src 'self'`, `frame-ancestors 'none'`), and puts every value on the page as text. Removing, approving and putting back need a confirmation in the page; a remote AI backend needs consent per request. Only API requests that pass these checks count as use (loading the page itself does not, since any web page can request it): the server stops after 30 minutes (by default) without one, but never during a scan, background copy/comparison job, or a request in progress. Every connection is served on its own, needs exactly one `Host` header (and a full URL may not name another server), with deadlines: headers within 10 seconds (which also limits idle kept-alive connections), a body within 10 seconds and at most 1 MiB, and writes that stall for 10 seconds end the connection. At most 64 connections are open at once. A client that sends slowly, holds back a body or never reads therefore ties up only its own connection, and only briefly; refused requests are answered without reading their body and closed. Requests handled at once are capped. Paths are shown with control and bidirectional characters replaced, so a crafted file name cannot disguise itself in a confirmation.

   The MCP server (`raccoon mcp`) acts as an agent on every call. Its tool list has no way to approve, reject, remember or restore (a test asserts this). `apply_plan` takes only a plan id that `create_plan` produced in the same server process less than 10 minutes ago by both the process and the wall clock (so sleep does not extend it), so an agent cannot hand it a plan file it wrote or edited. A real run uses the plan up and discards the scan it came from. At most 64 plans are kept. Every tool rejects arguments it does not define, and path arguments must be absolute or `~/…`. `suggest` uses only the backend in the user's config. The client's self-reported name is reduced to 1-32 safe characters before it is journaled; it is a label, not an identity.
3. **Plans are re-validated.** Before removing anything, each item is checked again:
   - its path must still match its rule and pass the protections;
   - its object identity (device, inode, kind, mtime, and creation time where the file system records it) must match what the scan recorded; kind rejects file/directory swaps, while creation time helps distinguish reused inodes subject to filesystem timestamp resolution (a plan or queued item without a creation time does not match one that has it);
   - age, allocated size, nested repositories and mount points are checked by walking the opened directory without following symlinks. An incomplete walk blocks removal. For project artifacts, apply validates the directory ancestry and queries the index from the opened Git metadata directory. Indirect layouts, such as worktree Git pointer files, block apply when the index cannot be verified;
   - it is decided again under the current policy.

   Risk and removal mode come from the rule, never from the plan file. A plan can only make removal safer (trash instead of delete).

   The removal itself does not trust the path either. The item is opened without following a symlink and its device, inode and creation time are compared with the check a moment earlier; a symlink, another directory, or a swapped parent at the path is reported as "changed since plan" and nothing is removed. Deletion then works only through directory file descriptors: every entry is examined without following links, subdirectories are opened with `O_NOFOLLOW` and the opened directory is compared with what was examined (one swapped for a symlink or another directory mid-way stops the removal), a directory on another device (a mount point) stops it, nesting deeper than 512 levels stops it, and symlinks inside the tree are removed as links. The private trash moves the opened directory with a rename that refuses to overwrite and checks what arrived; the system trash takes a path, so the check runs right before it and, on macOS, again on the item that landed in the trash (a mismatch is put back). Restore on macOS and from the private trash renames with `renameatx_np(RENAME_EXCL)` / `renameat2(RENAME_NOREPLACE)`, so nothing that appears at the original path meanwhile is replaced; on a file system without that call (exFAT, some network file systems) restore refuses. Restore from the Linux system trash goes through the trash crate, which reserves the original path (`mkdir` or exclusive create) and then renames over its own placeholder: an occupied path is refused, but the final rename is a plain one, not the atomic no-replace rename.
4. **Reversible by default.** Only regenerable items are deleted permanently by default; everything else goes to the trash and is journaled.
5. **No telemetry.** Scanning never reads file contents. raccoon itself makes no network calls (it asks Docker only through a local socket; see 6). AI suggestions are advice only and cannot change a decision. The default backend runs on-device; a remote backend (claude, codex) is used only when chosen explicitly, and by agents only when the config selects it. It receives item metadata (never file contents; paths outside home are shortened to their last two components). Claude runs with all tools, MCP servers, plugins and hooks disabled. Codex runs with the user's config ignored and its shell, apps, plugins, hooks and agent features disabled, in a read-only sandbox. Before each use raccoon asks codex (`features list`, empty `CODEX_HOME`) whether command execution is really off; if `shell_tool`, `unified_exec` or `unified_exec_tty` stays on or is missing from the list, codex is refused. The measured versions, codex-cli 0.164.0 and 0.166.0, keep `unified_exec` on despite `--disable` (0.166.0 also ignores `-c features.unified_exec=false`), and a probe showed 0.164.0 could run `ls` and `echo` inside the read-only sandbox, so they are refused: a crafted file name could otherwise make it read files and put their contents in its advice. If a future codex passes that check, raccoon also reads codex's event log (`exec --json`) and keeps the answer only if the log shows a completed turn with a message and nothing but the model writing or reasoning. A command, a tool or MCP call, a web search, a file change, an unknown event, an unreadable line or a missing log discards the answer (`ai_refused`); a failed run is reported with codex's own error message, never a raw event. This second check has limits: it runs after the fact, so whatever a command read would already have reached OpenAI, and the log is codex's own report, so an action codex does not log goes unseen. It keeps a tainted answer from being trusted; preventing the command stays the job of the first check. Both run from an empty temporary directory in their own process group, which is killed on timeout or cancel, with output capped. The answer is validated: unknown ids and malformed rows are dropped, and text is sanitized before display. File names are untrusted input to the model; a prompt-injection attempt can at most change advice text.
6. **Docker is read, never changed.** A scan without roots or rule filters (CLI or MCP, so agents can trigger it too) runs `docker context inspect` and `docker system df`, both read-only, with fixed arguments, a 10 s timeout and cancellation; no input can change the program's arguments. If `DOCKER_HOST` or the current docker context points anywhere but a local `unix://` socket, docker is not asked. The prune command is shown as advice for the user; raccoon never runs it. Docker's error text is shortened and sanitized before it is shown.
7. **Untrusted repositories.** Git runs without a shell, under a timeout, with `core.fsmonitor` disabled and `LC_ALL=C`. If Git cannot answer, scan marks the item for review and apply fails for that item. The scan looks for `.git` entries and `HEAD` files before invoking Git. Apply verifies repository markers through open descriptors.

## Content-reading operations and desktop distribution

Ordinary Clean/Explore scans read filesystem metadata. Duplicate comparison and
archive verification explicitly read file contents locally; Preview opens a
selected supported file in the OS viewer. Keep/Ignore/Snooze preferences are
rechecked at apply time, including for old plans. Personal-file removal remains
human-reviewed and Trash-only. An archive copy never removes its original.
Removing originals is a separate confirmation and repeats both byte and metadata
verification; a disconnected, altered or unreadable copy prevents removal.

Browser copy/comparison work runs in one cancellable background job per server.
Repeated submissions and removal during that job are refused. Cancellation and
failure never publish an archive as verified; partial destination files may
remain. Duplicate discovery has file/read limits and reports partial results.
Extended-attribute verification is bounded at 16 MiB per file and fails closed.
The macOS native-copy callback retains no pointers beyond its synchronous call.

Linux x86-64 subprocesses use the standard fork/exec error pipe with an empty
async-signal-safe pre-exec callback. This preserves missing-executable errors
under user-mode emulation without misclassifying a real program that exits 127.

Releases distribute CLI/source archives and checksums, with a Homebrew formula
that builds from the pinned source archive. The release scripts do not access
Apple accounts, use Developer ID certificates, or submit software for notarization.
They preserve the compiler's executable signature. Checksums detect download
mismatch but do not establish an Apple-verified publisher identity. Local macOS
Preview and QA bundles use ad-hoc signatures and are excluded from CLI downloads;
the QA bundle is bound to an isolated generated home. No script removes quarantine
attributes or changes Gatekeeper settings. Release scripts do not publish or
install anything automatically and never persist credentials.

Object identity also records whether an item is a directory, regular file or
symlink. Plans from before that field was recorded require a fresh scan. Creation
timestamps can be absent or coarse, and filesystems can reuse an inode; metadata
identity is not a uniqueness guarantee for a same-kind replacement with identical
timestamps. Avoid modifying selected paths during review. Descriptor checks and
the separate file/tree guards still apply at removal time.

## Accepted residual risks

The owner accepted these on 2026-10-28 (gates G-M1-R1 and G-M1-ACC). The entries on the last step of a delete, the Linux system trash, the restore destination parent and deep trees were accepted with the descriptor-based removal on 2026-11-18 (gate G-SPEC-1).

- **Shell-capable agents.** An agent with arbitrary shell or PTY access can pretend to be a human at the prompts. It can also edit `~/.config/raccoon/config.toml` or `decisions.toml`, or point `RACCOON_HOME` at a config it controls. The terminal check and the typed confirmation are defense in depth, not a boundary. For agents, use the MCP server (`raccoon mcp`), which runs every call with agent authority and has no approve, reject, remember or restore tool. Giving an agent the MCP server *and* a shell gives it the shell's authority.
- **Final-check race**. A `.git` created inside an item between the final check and the removal is not caught; it is removed with the item. (Swaps of the item or its parents, and mount points that appear, are caught; see 3.)
- **Last step of a delete**. After the tree is emptied through its descriptor, the now-empty directory is removed by name after one more identity check. A swap in that instant can at most remove another *empty* directory; it is reported as a failure, not a success.
- **Concurrent changes during apply**. An open directory keeps the measurement tied to that directory, but it does not snapshot its contents or the Git index. Git resolves repository metadata from its working directory and that metadata can still change. Removal checks the target's identity again.
- **Linux system trash**. The freedesktop trash takes a path and does not say where the item went, so only the check right before the call applies. The item swapped in would land in the trash, not be deleted.
- **Restore destination parent**. Restore resolves the original path's parent normally; if a parent was swapped for a symlink, the item is restored there. It is the user's own data and nothing is lost.
- **Deep trees**. Deletion keeps one descriptor per directory level, as std does. A tree deeper than the open-file limit, or than 512 levels, fails partway and is reported as failed.
- **Unicode normalization**. Path override globs compare bytes. On macOS, an NFC glob may not match an NFD path. Hard protections are not affected, because they compare canonical paths returned by the filesystem.
- **Broken gitfiles**. A parent repository with a broken `.git` file is treated as "not a repository", so its artifacts count as untracked.
- **Plan hashes detect edits, not authorship.** A plan's hash shows whether it changed. It does not prove who made it. This is acceptable because everything is re-validated at apply time (guarantee 3).
- **Read-only tools see names and sizes anywhere readable.** `explore` and `explain_policy` (CLI and MCP) list file names, sizes and modification times of any folder the user can read, including protected ones such as `~/.ssh`. They never read contents or remove anything; protections apply to removal.
- **Whoever has the web link is you.** The token is in the link `raccoon web` prints, in a private file (mode 0600, deleted after a minute) that hands it to the browser without putting it on a command line, and in that tab's session storage and possibly the browser's history. Anything that can read your terminal, your files or that browser profile can use it while the server runs. A shell-capable agent started from your terminal could start `raccoon web` itself; see "Shell-capable agents".
- **A local program can slow the web UI.** A process on this machine (no token needed) can keep opening connections that hang until their deadlines; while it keeps all 64 slots busy, the page cannot connect (it retries once, then says the server has stopped; reload once the flood ends). It cannot stop the server, keep it alive past its idle timeout, interrupt a removal (API work always runs to the end) or read the token. Browsers send requests promptly, so a web page is not expected to be able to do this.
- **Config rules are trusted.** Rules in your own config are trusted, within the protections above.
- **Linux** is checked through the local container matrix, including OS Trash in a disposable container home. Container checks do not replace desktop-session acceptance.

## `RACCOON_HOME`

Setting `RACCOON_HOME` isolates raccoon from your real home:

- config and state are read from that directory;
- trashed items go to a private trash under its state directory, not the system trash.

raccoon refuses to run as root, and when the home directory is `/`, a system location, or a directory that holds every user's home (`/Users`, `/home`).

## Reporting

Private vulnerability reporting is enabled. Use [GitHub's private report form](https://github.com/puzzledbit/raccoon/security/advisories/new) for security issues, rather than a public issue. If the form is unavailable, ask a maintainer for a private contact channel before sharing vulnerability details. Do not include credentials, browser access tokens or unrelated personal files in a report.
