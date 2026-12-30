# Try Raccoon with generated files

This walkthrough is for people trying Raccoon for the first time. You do not need
to know how its code works. Allow about 15 minutes and record where the wording,
controls or results are unclear. Getting stuck is useful feedback.

## Install and open

For Homebrew users:

```sh
brew tap puzzledbit/tap
brew install puzzledbit/tap/raccoon
raccoon --version
```

The current stable version is `raccoon 0.3.0`. Homebrew builds it from source and
may download Rust and compiler dependencies, so installation can take a while.
The [distribution guide](distribution.md) also covers prebuilt downloads and
Linux desktop/Debian installation. Record the method you used and any help needed.

Run `raccoon web` from a terminal for the browser dashboard. Before scanning your
own folders, use the generated-home setup below to try removal and recovery.

## Set up the test home

From a downloaded source archive or a checkout of this repository, use Python 3
to create a new home containing only generated examples. A maintainer can help
with this setup before an independent session begins.

On macOS or Linux, in the repository folder:

```sh
raccoon_test_parent="$(mktemp -d "${TMPDIR:-/tmp}/raccoon-user-test.XXXXXX")"
raccoon_test_home="$raccoon_test_parent/home"
python3 scripts/make-qa-home.py "$raccoon_test_home"
RACCOON_HOME="$raccoon_test_home" raccoon web
```

Keep this terminal open. Stop this test server with Ctrl-C when finished. A later
plain `raccoon web` uses your normal home; repeat the `RACCOON_HOME` command to stay
in the test home. The generator refuses an existing destination. Use a fresh home
for each participant so preferences, previous scans and history do not affect them.

The generated home contains PDFs, a screenshot, two identical PDF copies and
large example filenames for an installer, archive and screen recording. The last
three contain placeholder data and cannot be installed, unpacked or played.
The examples are marked as last modified 60 days ago. AI is disabled.

`RACCOON_HOME` keeps config, history and Trash inside the generated home. This
walkthrough does not exercise your system Trash, real personal files, cloud
storage or installed apps. It still shows the real filesystem's capacity and
available space; those figures do not describe just the generated examples.

## First-use tasks

Try these tasks without coaching first. If someone helps, note the task and the
help needed. Explain what you expect before confirming a removal.

| Task | What to try | What to observe |
| --- | --- | --- |
| Start small | Open Home, choose Downloads, then **Scan selected folder**. | Nothing is scanned automatically. The last completed scan says `~/Downloads`. |
| Understand the figures | Compare Available on disk, Ready to clean and Needs review. | Disk figures describe the filesystem. Discovered-file totals cover the selected folder. Personal files need review. |
| Review general files | Open Clean. Find the generated PDF, installer, archive and recording. | Five generated files appear. Each says **Your files** and **Review required**. None is selected automatically. |
| Narrow the list | Try **Old downloads (30+ days)**, **Recent downloads (under 30 days)** and **Screen recordings** in Quick filter. | Old downloads shows all five examples, recent downloads none, and recordings one. Age is modification time, not a known download date. |
| Inspect one file | Return to **All items**, then select the `Trip itinerary.pdf` row. | Details say the file would go to Trash. Can you find its path, size and proposed action? |
| Cancel a removal | Check just that PDF and choose **Remove 1 item**. Read the review and choose **Cancel**. | The confirmation names one file and **Move to Trash**. Cancel leaves it in place. |
| Try Trash and Undo | Open that review again and confirm. Read the result, then choose **Undo**. | The result says the file moved to Trash and still uses space. Undo brings the PDF back. No permanently deleted allocation is claimed. |
| Find screenshots | Choose Home, change the folder to Desktop and scan. In Clean, choose the Screenshots quick filter. | One generated screenshot appears. A screenshot filter on the earlier Downloads scan is empty because Desktop was outside that scan. |
| Check the keyboard | Use Tab/Shift+Tab, Space on a file checkbox, and Enter on buttons. Open a review and cancel it. | Focus is visible. Review starts on Cancel. Cancel returns focus to the control that opened the review. |

Do not empty Trash as part of the test. A space change after moving or restoring
a file is not proof of the file's size: other activity, snapshots and shared
blocks affect available space. Do not treat a small generated-file scan as a
whole-disk performance benchmark.

## Accessibility and other platforms

Repeat the tasks with your usual keyboard and assistive technology. Record its
name/version, browser/version, and OS/version. Check heading and table navigation,
file checkbox names, risk/action text, confirmation announcements, focus order,
canceling, the removal result and Undo. A readable accessibility tree or an agent
keyboard check is not a passed screen-reader session.

On a real Linux desktop, also check the installed app-menu launcher, native
confirmation, browser opening, file-manager actions and restore with generated
files. OS Trash acceptance is a separate maintainer check using only explicitly
generated files; the isolated walkthrough above uses private Trash. Containers
cannot establish desktop-session compatibility.

| Area | Current evidence | Still needed |
| --- | --- | --- |
| Public downloads | All 18 v0.3.0 assets downloaded and matched expected checksums. | Reports from independent installations. |
| macOS ARM64 Homebrew | Build/formula checks on macOS 26.6.2; browser review, private Trash/Undo, filters and keyboard cancellation exercised in an agent walkthrough. | Independent first use and native assistive-technology sessions. |
| Linux ARM64/x86-64 | Homebrew build/formula tests and clean Ubuntu 24.04/Debian 13 package installs in local containers. | Independent installations and real desktop/launcher acceptance. |
| Older macOS / Intel Mac | No verified runtime claim. | Devices running the intended OS/architecture and a complete walkthrough. |
| Screen readers | No verified acceptance claim. | Actual screen-reader users completing the workflow. |

## Send feedback

Use the [usability feedback form](https://github.com/puzzledbit/raccoon/issues/new?template=usability_feedback.yml)
for confusing steps or the [bug report form](https://github.com/puzzledbit/raccoon/issues/new?template=bug_report.yml)
for reproducible failures. A useful report includes:

- Raccoon version, installation method, OS/architecture and browser/version.
- Whether this was independent first use, a guided session or a maintainer/agent check.
- The task, expected result, observed result, approximate time and any help needed.
- Whether you used generated data, and what happened when you canceled or restored.
- For accessibility feedback, the assistive technology/version and the exact control or announcement involved.

Issues are public. Use an anonymous test ID if needed; do not post participant
names, personal paths, private screenshots, recordings or file contents. Never
share the browser's access-token link. Security concerns go to the
[private report form](https://github.com/puzzledbit/raccoon/security/advisories/new).
Keep participant recordings and raw session notes outside Git history. Record
unavailable tests as **not tested**, not passed. Any resulting fixes should use a
new release, leaving v0.3.0's tag and assets unchanged.
