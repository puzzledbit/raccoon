# Install and distribute Raccoon

## Choose an install method

| Method | Platform | Requirements |
| --- | --- | --- |
| Desktop download, when released | Apple silicon macOS; Linux x86-64 and ARM64 | macOS ZIP/DMG contains the app. Linux `-desktop.tar.gz` includes a stable user-local installer. |
| CLI archive, when released | Apple silicon macOS; Linux x86-64 and ARM64 | Archive root contains `raccoon` and both licenses. Match OS/architecture. |
| Debian package, when released | Linux amd64 and arm64 | Install the matching `.deb`; desktop entry recommends Zenity and xdg-utils. |
| Source install | macOS and Linux | Rust 1.89 or newer. Default features on Apple silicon require the macOS 26 SDK at build time. Use `--no-default-features` to omit on-device AI and the web UI. |

The next release candidate is 0.3.0. Verification and packaging run locally through [the release checklist](release-checklist.md), without GitHub CI. This checkout does not imply that public assets or package channels are already available.

Public macOS desktop downloads require Developer ID Application signing and accepted Apple notarization, with a stapled ticket and Gatekeeper assessment. `Raccoon Preview.app` is an ad-hoc-signed development build; `Raccoon QA.app` uses generated isolated files. Neither is a public release. A checksum verifies download consistency and does not replace code signing. Do not bypass OS security warnings to install a preview.

## Desktop installation

For a released macOS ZIP, verify its SHA-256 sidecar, extract it, and move **Raccoon.app** to Applications. A released DMG contains the app and an Applications shortcut. Open the app and confirm the native launch dialog; choose a folder before scanning. On Linux, extract the matching `-desktop.tar.gz`, then run `python3 install-desktop.py` from that folder. It installs `~/.local/bin/raccoon` and a user app-menu entry; the extracted folder can then be removed. Use `--replace` to update, or `--prefix` for a different stable installation directory. Linux desktop launch requires Zenity, and Preview requires xdg-open. No administrator access is needed for the portable installer.

To prepare local development downloads:

```sh
cargo build --release --locked -p raccoon-cli
python3 scripts/package-desktop.py --dmg
```

Artifacts and checksums are written under `dist/artifacts`. Public macOS packaging adds `--release --sign-identity 'Developer ID Application: …' --notary-profile EXISTING_PROFILE`. These are identity/profile names, not passwords. The script fails if credentials, certificate class, notarization or Gatekeeper checks fail. A generated QA home cannot enter a public build. Packaging receipts describe signing checks, not the complete release gate.

## Verify and install a release archive

From [GitHub Releases](https://github.com/puzzledbit/raccoon/releases), download the archive for your platform and its matching `.sha256` file. In the download directory, run the following, substituting the release version and platform from the filenames:

```sh
archive=raccoon-0.3.0-macos-arm64.tar.gz
shasum -a 256 -c "$archive.sha256" &&
  tar -xzf "$archive" &&
  mkdir -p "$HOME/.local/bin" &&
  install -m 755 raccoon "$HOME/.local/bin/raccoon" &&
  "$HOME/.local/bin/raccoon" --version
```

Start with `raccoon explore .` to inspect disk usage or `raccoon scan .` to preview cleanup decisions. Add `$HOME/.local/bin` to `PATH` if needed.

## Prepare the Homebrew tap

After all three platforms pass local verification, collect their CLI archives and checksum files in one directory. Verify that each runs on its intended platform and reports the expected version. Publication is a separate authorized action. Desktop archives cannot substitute for the CLI archive layout.

Generate the formula from those verified archives (requires Python 3.11 or later):

```sh
python3 scripts/generate-homebrew-formula.py 0.3.0 ./dist > /tmp/raccoon.rb
```

Put the generated file in `Formula/raccoon.rb` in the tap repository. The generator checks the archive checksums and layout, and pins each platform URL and hash. Before announcing the tap, run `brew install` and `brew test` on all three platforms.

When the `puzzledbit/homebrew-tap` repository and its assets are available to the intended users, the install command will be:

```sh
brew install puzzledbit/tap/raccoon
```

## Install with Cargo

From a checkout of the release tag, run `cargo install --locked --path crates/raccoon-cli`. The crate is named `raccoon-cli` and installs the `raccoon` executable.

Once the crates are on crates.io, use `cargo install --locked raccoon-cli`. Once GitHub release assets are also accessible, `cargo binstall raccoon-cli` can use the prebuilt archives on the three supported targets.

Before publishing, run `cargo package --workspace --locked` on a clean release checkout. Publish workspace crates in dependency order, waiting for each to appear in the registry before publishing its dependents. Publish `raccoon-core` first, then `raccoon-ai`, followed by `raccoon-tui`, `raccoon-mcp` and `raccoon-web`, and finally `raccoon-cli`.

## Install a Debian package

Download the matching `.deb` and `.sha256` from GitHub Releases. For example, on amd64:

```sh
sha256sum -c raccoon_0.3.0_amd64.deb.sha256 &&
  sudo apt install ./raccoon_0.3.0_amd64.deb
```

## Prepare a signed APT repository

On Debian or Ubuntu with `apt-utils`, `dpkg-dev` and GnuPG installed, collect both architectures' Debian packages and checksums from the same verified release. Use the full fingerprint of the release signing key already available to GnuPG:

```sh
bash scripts/build-apt-repo.sh 0.3.0 ./dist ./apt-repo "$RACCOON_SIGNING_FINGERPRINT"
```

The script requires a new output directory. It generates package indexes, signed release metadata, and the public keyring. Stage the complete tree on an HTTPS host before switching clients to it. Keep the signing key outside the hosted tree and distribute its fingerprint through a trusted channel.

Once the repository is hosted, verify the downloaded keyring against that fingerprint and install it at `/etc/apt/keyrings/raccoon.gpg`. Add the following to `/etc/apt/sources.list.d/raccoon.sources`, replacing the example host with the published repository URL:

```text
Types: deb
URIs: https://packages.example.org/raccoon
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/raccoon.gpg
```

Run `sudo apt update` followed by `sudo apt install raccoon`.
