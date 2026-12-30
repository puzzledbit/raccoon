# Contributing

raccoon deletes files, so changes are judged first on whether they can delete the wrong thing. Read [SECURITY.md](SECURITY.md) before touching removal, policy or protections.

By submitting a contribution for inclusion, you agree to license it under both [MIT](LICENSE-MIT) and [Apache-2.0](LICENSE-APACHE), unless you explicitly state otherwise.

## Build and check

Rust 1.89 or newer. On Apple silicon the default build includes on-device AI and requires the macOS 26 SDK. For a portable CLI/TUI/browser build, use `--no-default-features --features web`; the Homebrew formula uses this configuration. `--no-default-features` alone also omits the browser UI. Runtime support on older macOS versions must be verified separately.

```bash
cargo build --workspace --locked
```

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets --locked -- -D warnings
```

```bash
cargo test --workspace --locked
```

```bash
cargo install --locked cargo-deny --version 0.20.2
```

```bash
cargo deny check
```

Release verification runs locally; automatic GitHub CI stays disabled. With Python 3.11+, Node.js, Rust, the macOS SDK on a Mac, and a local Docker engine for Linux:

```sh
python3 scripts/verify-release.py --matrix all
```

The runner checks default and minimal builds sequentially, Clippy, tests, browser code, CLI packaging, Rust 1.89, dependency advisories, and Linux installation. Logs and a source-digest receipt go to `dist/verification`. Use `--allow-dirty` during development; its receipt records uncommitted inputs. Docker uses named `raccoon-release-*` work/cache volumes and never prunes unrelated data. CLI releases use `scripts/package-cli.py --source` and a source-building Homebrew formula. Apple signing identities, notarization profiles and Apple account access are not used. See [the release checklist](docs/release-checklist.md).

## Rules for changes

- **Automated tests use temporary homes and private Trash.** The separate opt-in `--system-trash` acceptance example creates its own generated files, exercises OS Trash and restore, and never selects existing user files or empties Trash. Linux runs this check inside its container. `scripts/test-macos-volume.py` checks disk-full behavior on a new disposable image.
- **Agents get less authority than humans**, and that check lives in `raccoon_core::Session`. A new frontend must not create `Actor::Human` without an interactive human behind it. Desktop entry requires a native confirmation; web entry requires an interactive terminal.
- **`--json` and MCP output follow `crates/raccoon-core/schemas/raccoon.v1.schema.json`.** Tests validate every document against it with unknown fields forbidden, so a new field needs a schema change, and a removed or renamed field needs a new schema version.
- **No network calls** except the AI backend the user configured.
- New cleanup rules need a positive and a negative fixture test, and the right risk class: `regenerable` only if a normal build recreates it without a download.
- Keep `unsafe` confined to reviewed OS boundaries, including the macOS native-copy callback. Each pointer and descriptor lifetime needs a safety comment; native copying must support cancellation and preserve metadata.

## Benchmark

`scripts/bench.sh` compares a full walk with `dua`; see [docs/benchmark.md](docs/benchmark.md).

## Commits

Small, focused commits with a one-line imperative message (e.g. `Add rule for Bazel output`).

## Feedback and first-use testing

Use the [bug report form](https://github.com/puzzledbit/raccoon/issues/new?template=bug_report.yml)
for reproducible problems, the [feature request form](https://github.com/puzzledbit/raccoon/issues/new?template=feature_request.yml)
for a task Raccoon should help with, or the [usability feedback form](https://github.com/puzzledbit/raccoon/issues/new?template=usability_feedback.yml)
for confusing or unsuccessful first-use steps. Include the Raccoon version, OS
version, installation method and the smallest generated example that reproduces
the problem. Redact personal paths, file contents and browser access tokens.
Security issues belong in the [private report form](https://github.com/puzzledbit/raccoon/security/advisories/new).

The [user testing guide](docs/user-testing.md) provides an isolated generated-home
walkthrough, platform and accessibility checks, and a result format. Report
automated/agent checks separately from independent user sessions. Do not put
participants' names, recordings or private environment logs in Git history.

If you have a checkout from before the pre-release history cleanup, follow the
[history cleanup notice](docs/history-redaction.md) before contributing.
