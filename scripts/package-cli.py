#!/usr/bin/env python3
"""Package CLI releases and optional source without Apple credentials or publishing."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from release_artifacts import ROOT, checksum, cli_archive, install_artifact, run, version_of


def source_archive(version, work):
    dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT)
    if dirty:
        raise ValueError("Source archives require a clean committed checkout")
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    archive = work / f"raccoon-{version}-source.tar.gz"
    subprocess.run(["git", "archive", "--format=tar.gz", f"--prefix=raccoon-{version}/",
                    f"--output={archive}", revision], cwd=ROOT, check=True)
    return archive, revision


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/raccoon")
    parser.add_argument("--output", type=Path, default=ROOT / "dist/artifacts")
    parser.add_argument("--source", action="store_true", help="Include clean tracked source for Homebrew")
    parser.add_argument("--replace", action="store_true", help="Replace previously generated artifacts")
    args = parser.parse_args()
    try:
        if sys.platform not in ("darwin", "linux"):
            raise ValueError("CLI packaging supports macOS and Linux only")
        binary = args.binary.resolve(strict=True)
        args.output = args.output.resolve()
        args.output.mkdir(parents=True, exist_ok=True)
        version = version_of(binary)
        run([binary, "--help"], capture=True)
        receipt = {"version": version, "kind": "cli", "apple_account_used": False,
                   "signing": "Build output preserved; no publisher signing performed",
                   "notarization_requested": False, "published": False, "artifacts": {}}
        with tempfile.TemporaryDirectory(prefix=".raccoon-cli-", dir=args.output) as directory:
            work = Path(directory)
            outputs = [cli_archive(binary, version, work)]
            if args.source:
                archive, revision = source_archive(version, work)
                outputs.append(archive)
                receipt["source_revision"] = revision
            for artifact in outputs:
                target = args.output / artifact.name
                install_artifact(artifact, target, args.replace)
                receipt["artifacts"][target.name] = checksum(target)
        receipt_path = args.output / "cli-release.json"
        receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
        print(receipt_path)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Packaging failed: {error}\n")


if __name__ == "__main__":
    main()
