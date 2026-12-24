#!/usr/bin/env python3
"""Generate a Homebrew tap formula from verified Raccoon release archives."""

import argparse
import hashlib
from pathlib import Path
import re
import tarfile


def verified_sha256(directory: Path, version: str, platform: str) -> str:
    archive = directory / f"raccoon-{version}-{platform}.tar.gz"
    checksum = archive.with_name(f"{archive.name}.sha256").read_text().split()
    if len(checksum) != 2 or checksum[1] != archive.name:
        raise ValueError(f"expected checksum for {archive.name}")
    with archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum[0].lower() != actual:
        raise ValueError(f"SHA-256 mismatch for {archive.name}")
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        expected = {"raccoon", "LICENSE-MIT", "LICENSE-APACHE"}
        if len(members) != len(expected) or {member.name for member in members} != expected:
            raise ValueError(f"{archive.name} must contain the binary and both licenses")
        if any(not member.isfile() or not member.size for member in members):
            raise ValueError(f"{archive.name} must contain nonempty regular files")
        if not package.getmember("raccoon").mode & 0o111:
            raise ValueError(f"{archive.name} lacks a nonempty executable")
    return actual


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="release version without the v prefix")
    parser.add_argument("artifacts", type=Path, help="directory with release archives and checksum files")
    args = parser.parse_args()
    if not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", args.version, re.ASCII):
        parser.error("version must be a stable MAJOR.MINOR.PATCH version")
    try:
        mac = verified_sha256(args.artifacts, args.version, "macos-arm64")
        linux = verified_sha256(args.artifacts, args.version, "linux-x86_64")
        linux_arm = verified_sha256(args.artifacts, args.version, "linux-arm64")
    except (OSError, ValueError, tarfile.TarError) as error:
        parser.error(str(error))
    print(f'''class Raccoon < Formula
  desc "Review disk usage, large personal files, and cache cleanup"
  homepage "https://github.com/puzzledbit/raccoon"
  version "{args.version}"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    depends_on arch: :arm64
    url "https://github.com/puzzledbit/raccoon/releases/download/v{args.version}/raccoon-{args.version}-macos-arm64.tar.gz"
    sha256 "{mac}"
  end

  on_linux do
    on_intel do
      url "https://github.com/puzzledbit/raccoon/releases/download/v{args.version}/raccoon-{args.version}-linux-x86_64.tar.gz"
      sha256 "{linux}"
    end

    on_arm do
      url "https://github.com/puzzledbit/raccoon/releases/download/v{args.version}/raccoon-{args.version}-linux-arm64.tar.gz"
      sha256 "{linux_arm}"
    end
  end

  def install
    bin.install "raccoon"
    doc.install "LICENSE-MIT", "LICENSE-APACHE"
  end

  test do
    assert_equal "raccoon #{{version}}", shell_output("#{{bin}}/raccoon --version").strip
  end
end''')


if __name__ == "__main__":
    main()
