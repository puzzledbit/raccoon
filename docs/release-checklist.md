# CLI release checklist

Raccoon follows CLI/source distribution with versioned archives, checksums and
a source-building Homebrew formula. Do not use Apple accounts, Developer ID
certificates or notarization. Verification runs locally; do not dispatch GitHub
Actions, replace existing tags, make the repository public or publish downloads
as part of verification.

1. Select a clean exact revision. Workspace crates and path dependencies must
   report the same intended version. The published stable release is 0.3.0;
   select a new version for a future release and leave published tags/assets intact.
2. Run `python3 scripts/verify-release.py --matrix all --system-trash` on macOS
   with Rust, Python 3.11+, Node.js, the SDK for the default Apple AI feature,
   and local Docker. This checks default/minimal configurations sequentially,
   lint, tests, CLI archives, Rust 1.89, dependencies and Linux installation.
   Keep all logs and `verification.json` receipts. `--allow-dirty` is for
   development; a publication revision needs a clean receipt.
3. Run `python3 scripts/test-macos-volume.py` for generated-file disk-full and
   disconnected-destination checks. Never select existing personal files or
   empty system Trash. Confirm failure keeps each generated original.
4. On the clean verified revision, run
   `python3 scripts/package-cli.py --source --output dist/artifacts`. Collect
   the tested Linux CLI archives and sidecars with the macOS CLI and source
   archive. Verify every SHA-256 sidecar, executable version and archive layout.
   No macOS `.app`, DMG, QA home or credential belongs in the release payload.
5. Generate the source formula with
   `python3 scripts/generate-homebrew-formula.py 0.3.0 dist/artifacts`.
   Test a source installation and `brew test` on each platform before claiming
   Homebrew support there. The formula uses
   `--no-default-features --features web`, retaining the TUI/browser UI without
   experimental Apple AI or the macOS 26 SDK requirement. Verify source archive
   version and hash; no certificate or notarization setup is needed.
6. Check generated-file TUI/browser flows: scope, partial warnings, filters,
   duplicate keeper review, copy progress/cancellation/failure, separate Trash
   review and Undo. Check keyboard controls and accessible labels. Record real
   screen-reader and OS-runtime checks separately; never mark unavailable checks
   as passed or claim older macOS support from deployment metadata alone.
   Native macOS app/DMG preview acceptance is separate from CLI distribution.
7. For Linux, keep portable installation and Debian extraction/run receipts.
   Before claiming a distro, install the package in a fresh container of that
   exact distro. Tap/APT hosting and crates.io publication are separate channels
   requiring their own checks. Do not advertise channels that are unavailable.
8. Review release notes, repository/license metadata and fetched history for
   private material. GitHub private vulnerability reporting is enabled only
   after a separate decision to make the repository public; leave it deferred
   while private. Request the separate publication decision before creating a
   new tag, uploading assets or changing visibility. Never replace old releases.

`scripts/package-desktop.py` is optional: it creates local ad-hoc macOS Preview/QA
bundles or Linux launcher archives. It has no account-based signing or
notarization options. CLI users can run `raccoon web` or `raccoon desktop`
without a distributed macOS app bundle. Release scripts never publish or change
OS security settings.
