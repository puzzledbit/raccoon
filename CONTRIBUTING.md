# Contributing

raccoon deletes files, so changes are judged first on whether they can delete the wrong thing. Read [SECURITY.md](SECURITY.md) before touching removal, policy or protections.

## Build and check

Rust 1.89 or newer. On Apple silicon the default build includes on-device AI (Apple Foundation Models, macOS 26 SDK, linked weakly so the binary still runs on older macOS); `--no-default-features` builds without it.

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

CI (`.github/workflows/ci.yml`) runs the same with and without default features, plus a build with Rust 1.89 and `cargo deny`. While the repository is private it runs only when started (Actions tab, or `gh workflow run ci.yml --ref <branch>`), on Linux only. Once it is public, every push to `main` and every pull request runs it on Linux and macOS.

## Rules for changes

- **Tests never touch your real home or trash.** Every test uses a temporary home (`RACCOON_HOME` or `Env::with_home`); in isolated mode trashed items go to a private trash.
- **Agents get less authority than humans**, and that check lives in `raccoon_core::Session`. A new frontend must not create `Actor::Human` without an interactive human behind it.
- **`--json` and MCP output follow `crates/raccoon-core/schemas/raccoon.v1.schema.json`.** Tests validate every document against it with unknown fields forbidden, so a new field needs a schema change, and a removed or renamed field needs a new schema version.
- **No network calls** except the AI backend the user configured.
- New cleanup rules need a positive and a negative fixture test, and the right risk class: `regenerable` only if a normal build recreates it without a download.
- Keep `unsafe` out; the two exceptions (`geteuid` in `env.rs`, `kill` in `process.rs`) are commented.

## Benchmark

`scripts/bench.sh` compares a full walk with `dua`; see [docs/benchmark.md](docs/benchmark.md).

## Commits

Small, focused commits with a one-line imperative message (e.g. `Add rule for Bazel output`).
