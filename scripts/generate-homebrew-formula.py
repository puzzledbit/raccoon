#!/usr/bin/env python3
"""Generate a source-building Homebrew formula from a verified release source archive."""
import argparse
import hashlib
from pathlib import Path, PurePosixPath
import re
import tarfile
import tomllib


def verified_source_sha256(directory: Path, version: str) -> str:
    archive = directory / f"raccoon-{version}-source.tar.gz"
    checksum = archive.with_name(f"{archive.name}.sha256").read_text().split()
    if len(checksum) != 2 or checksum[1] != archive.name:
        raise ValueError(f"expected checksum for {archive.name}")
    with archive.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if checksum[0].lower() != actual:
        raise ValueError(f"SHA-256 mismatch for {archive.name}")
    prefix = f"raccoon-{version}"
    with tarfile.open(archive, "r:gz") as package:
        members = package.getmembers()
        if len(members) > 10000 or sum(member.size for member in members) > 512 * 1024 * 1024:
            raise ValueError("Source archive exceeds expected limits")
        names = set()
        for member in members:
            path = PurePosixPath(member.name)
            if (path.is_absolute() or ".." in path.parts or not path.parts
                    or path.parts[0] != prefix or ".git" in path.parts
                    or not (member.isdir() or member.isfile()) or member.name in names):
                raise ValueError("Unsafe source archive entry")
            names.add(member.name)
        required = ("Cargo.toml", "Cargo.lock", "crates/raccoon-cli/Cargo.toml", "LICENSE-MIT", "LICENSE-APACHE")
        for name in required:
            member = package.getmember(f"{prefix}/{name}")
            if not member.isfile() or not 0 < member.size <= 1024 * 1024:
                raise ValueError(f"Missing or invalid source file: {name}")
        manifest = package.extractfile(f"{prefix}/Cargo.toml").read().decode()
        if tomllib.loads(manifest)["workspace"]["package"]["version"] != version:
            raise ValueError("Source archive version differs from requested formula")
    return actual


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", help="release version without the v prefix")
    parser.add_argument("artifacts", type=Path, help="directory with source archive and checksum")
    args = parser.parse_args()
    if not re.fullmatch(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)", args.version, re.ASCII):
        parser.error("version must be a stable MAJOR.MINOR.PATCH version")
    try:
        digest = verified_source_sha256(args.artifacts, args.version)
    except (OSError, ValueError, KeyError, tarfile.TarError) as error:
        parser.error(str(error))
    print(f'''class Raccoon < Formula
  desc "Review disk usage, large personal files, and cache cleanup"
  homepage "https://github.com/puzzledbit/raccoon"
  url "https://github.com/puzzledbit/raccoon/releases/download/v{args.version}/raccoon-{args.version}-source.tar.gz"
  version "{args.version}"
  sha256 "{digest}"
  license any_of: ["MIT", "Apache-2.0"]

  depends_on "rust" => :build

  def install
    system "cargo", "install", "--locked", "--root", prefix,
           "--path", "crates/raccoon-cli", "--no-default-features", "--features", "web"
    doc.install "LICENSE-MIT", "LICENSE-APACHE"
  end

  test do
    assert_equal "raccoon #{{version}}", shell_output("#{{bin}}/raccoon --version").strip
    ENV["RACCOON_HOME"] = testpath
    system bin/"raccoon", "explore", testpath
    assert_match "Open the views", shell_output("#{{bin}}/raccoon web --help")
  end
end''')


if __name__ == "__main__":
    main()
