# Public release checklist

The release gate is local. Do not dispatch GitHub Actions, replace old tags, make
the repository public, or publish downloads as part of verification.

1. Review changes and select a clean exact revision. Workspace crates and their
   path dependencies must report the same version; the next release is 0.3.0.
2. Run `python3 scripts/verify-release.py --matrix all` on macOS with the SDK,
   Rust, Python 3.11+, Node.js and local Docker available. Linux ARM64 and amd64
   run in separate disposable work volumes. Keep every `verification.json` and
   log. Development runs may use `--allow-dirty`; those receipts are not proof
   of a clean release revision. Do not run feature test variants concurrently.
3. Run the explicit generated-file acceptance checks:
   `python3 scripts/verify-release.py --matrix native --system-trash` and
   `python3 scripts/test-macos-volume.py`. Never select existing personal data
   or empty system Trash. Confirm a missing/disconnected destination leaves its
   original untouched.
4. Make a new QA fixture using `python3 scripts/make-qa-home.py /tmp/NEW-QA-HOME`.
   Package with `--qa-home /tmp/NEW-QA-HOME`; launch the generated QA app normally.
   Check native Cancel/Continue and Preview, folder scope and reload, scan/partial
   errors, duplicate keeper review, copy/cancel/failure, separate Trash and Undo.
   Inspect desktop 1440×1000 and narrow 390×844 layouts, keyboard focus and both
   color schemes. Record what was actually checked; screenshots alone do not
   establish screen-reader accessibility. Linux GUI acceptance needs a real
   desktop with Zenity and xdg-open; containers establish runtime/package checks.
5. Build macOS public artifacts using `scripts/package-desktop.py --release`
   with an existing Developer ID Application identity and notarytool keychain
   profile. Require accepted notarization, staple validation and Gatekeeper
   assessment. Preview/QA builds cannot substitute. Review output receipts and
   verify every SHA-256 sidecar. Never put Apple secrets in Git or logs.
6. Check Linux dependency requirements, portable installation and Debian package
   extraction/run logs. Before claiming a supported distro clean install, install
   the package in a fresh container of that exact distro. Before announcing a
   tap/APT repository, test that actual channel separately.
7. Update release notes, demo and installation paths. Confirm repository/license
   metadata and the private vulnerability-reporting channel. Enable that channel
   when publication is separately authorized; never assume it is already active.
8. Only after all gates pass, request the separate publication decision. Create
   the new tag and upload the reviewed artifacts without replacing old releases.

Signing, notarization, unsupported hardware or GUI checks that cannot run are
release blockers, not skipped successes. See the local hardening work log for
this machine's concrete evidence and outstanding gates.
