# Install and distribute Raccoon

## Choose an install method

| Method | Platform | Requirements |
| --- | --- | --- |
| CLI archive | Apple silicon macOS; Linux x86-64 and ARM64 | Archive root contains `raccoon` and both licenses. Match OS/architecture. |
| Homebrew formula | macOS and Linux supported by Homebrew/Rust | Builds from a pinned source archive; includes CLI, TUI and browser UI. |
| Linux desktop download | Linux x86-64 and ARM64 | `-desktop.tar.gz` includes a stable user-local installer. |
| Debian package | Linux amd64 and arm64 | Install the matching `.deb`; desktop entry recommends Zenity and xdg-utils. |
| Source install | macOS and Linux | Rust 1.89 or newer. `--no-default-features --features web` keeps the browser UI without the macOS 26 SDK requirement. |

The stable [v0.3.0 release](https://github.com/puzzledbit/raccoon/releases/tag/v0.3.0) and [Homebrew tap](https://github.com/puzzledbit/homebrew-tap) are public. Verification and packaging run locally through [the release checklist](release-checklist.md), without GitHub CI. A hosted APT repository and crates.io publication are separate channels and are not part of this launch.

Public downloads were checked against all 18 published asset checksums. Homebrew builds and formula tests passed on macOS 26.6.2 ARM64 and Linux ARM64/x86-64 in local containers. The Mac check reused its installed Rust toolchain with a temporary local build-environment override; the published formula was unchanged. Debian packages were installed in clean Ubuntu 24.04 and Debian 13 containers on both Linux architectures. These checks do not establish older macOS, Intel Mac, Linux desktop-session or screen-reader compatibility; see the [user testing guide](user-testing.md).

Raccoon follows CLI/source distribution: no Apple Developer account, Developer ID certificate, notarization submission or stored Apple credentials are used. Release archives preserve the built executable, including any compiler-generated ad-hoc signature. A checksum verifies download consistency and does not establish an Apple-verified publisher identity. Browser-downloaded binaries may still be subject to macOS security checks; Homebrew source installation is the package-manager route. No release script changes OS security settings or removes quarantine attributes.

## Install with Homebrew

Install v0.3.0 from the public [Raccoon tap](https://github.com/puzzledbit/homebrew-tap):

```sh
brew tap puzzledbit/tap
brew install puzzledbit/tap/raccoon
raccoon --version
```

The formula builds a pinned source archive and installs Rust as a build dependency. It includes the CLI, terminal UI and browser UI, without experimental on-device Apple AI or the macOS 26 SDK requirement. Run `raccoon` for the terminal UI or `raccoon web` for the browser dashboard. Source installation takes a build step; prebuilt CLI archives are the alternative.

## Build release archives locally

From the clean release revision:

```sh
cargo build --release --locked -p raccoon-cli --no-default-features --features web
python3 scripts/package-cli.py --source
```

Artifacts and checksum sidecars are written under `dist/artifacts`. CLI archives contain only the executable and both licenses. `--source` adds `raccoon-0.3.0-source.tar.gz` from the exact Git commit and refuses uncommitted inputs. `cli-release.json` records the source revision, hashes and account-free packaging behavior. No `.app`, DMG or generated QA home enters CLI archives. The local verification runner also packages the CLI on every tested platform.

## Browser and optional launchers

After installing the CLI, run `raccoon` for the TUI or `raccoon web` for the browser dashboard. `raccoon desktop` offers a native confirmation before opening the browser (Linux requires Zenity). These features do not require a packaged macOS app.

On Linux, extract the matching `-desktop.tar.gz`, then run `python3 install-desktop.py` from that folder. It installs `~/.local/bin/raccoon` and a user app-menu entry; the extracted folder can then be removed. Use `--replace` to update, or `--prefix` for a different stable installation directory. Preview requires xdg-open. No administrator access is needed for the portable installer.

`python3 scripts/package-desktop.py` remains an optional launcher packager. On macOS it creates only a local ad-hoc-signed **Raccoon Preview.app**; `--qa-home GENERATED_HOME` creates **Raccoon QA.app**. Optional `--dmg` output is also a local preview. These are excluded from public CLI releases. The previous account-based signing/notarization options have been removed.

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

After the local matrix passes, generate the formula from the source archive and its checksum. It pins the source version and hash, builds with Rust, and retains the browser UI through `--no-default-features --features web`. Experimental on-device Apple AI is omitted, so the formula does not require the macOS 26 SDK or any Apple account. It can build on either CPU architecture supported by its Rust/Homebrew environment; this is separate from the available prebuilt release targets.

Generate the formula (requires Python 3.11 or later):

```sh
python3 scripts/generate-homebrew-formula.py 0.3.0 ./dist/artifacts > /tmp/raccoon.rb
```

Put the generated file in `Formula/raccoon.rb` in the tap repository. The generator checks the source checksum, archive layout and workspace version. Freeze the release commit before creating its source archive: a new commit requires a new archive and formula checksum. Stage the release and tap together, then publish the versioned source asset before making the tap available so its download URL resolves. Package/channel publication is a separate authorized action; no tap is created or pushed by the generator.

Before announcing support for a platform, test installation from the actual published tap and source URL on that platform:

```sh
brew install --build-from-source puzzledbit/tap/raccoon
brew test puzzledbit/tap/raccoon
```

Confirm `raccoon --version` reports `raccoon 0.3.0` and that `raccoon web --help` is available. Keep untested Homebrew platforms explicitly labeled as unverified. All release verification stays local; GitHub CI is not required.

## Install with Cargo

From a checkout or extracted source archive of the release, run `cargo install --locked --path crates/raccoon-cli --no-default-features --features web`. The crate is named `raccoon-cli` and installs the `raccoon` executable. This keeps the browser UI without the experimental Apple AI dependency. To build the default feature set with on-device AI on Apple silicon, omit those feature flags and provide the macOS 26 SDK.

Once the crates are on crates.io, use `cargo install --locked raccoon-cli --no-default-features --features web`. Once GitHub release assets are also accessible, `cargo binstall raccoon-cli` can use the prebuilt archives on the three supported targets.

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
