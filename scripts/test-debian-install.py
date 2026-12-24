#!/usr/bin/env python3
"""Clean-install a local release in disposable Ubuntu and Debian containers."""
import argparse
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifacts", type=Path)
    parser.add_argument("--architecture", choices=("arm64", "amd64"), required=True)
    args = parser.parse_args()
    endpoint = subprocess.check_output(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True).strip()
    if not endpoint.startswith("unix://") or os.environ.get("DOCKER_HOST"):
        parser.error("Clean-install acceptance requires a local Docker context")
    packages = list(args.artifacts.resolve().glob(f"raccoon_*_{args.architecture}.deb"))
    if len(packages) != 1:
        parser.error("Expected exactly one Debian package for this architecture")
    package = packages[0]
    expected = "raccoon " + package.name.split("_")[1]
    checks = []
    script = '''apt-get update
apt-get install -y --no-install-recommends "/dist/$1"
test "$(/usr/bin/raccoon --version)" = "$2"
install -d -m 700 -o nobody /tmp/raccoon-release-home
runuser -u nobody -- env HOME=/tmp/raccoon-release-home RACCOON_HOME=/tmp/raccoon-release-home /usr/bin/raccoon scan /tmp/raccoon-release-home --json > /tmp/raccoon-scan.json
test -s /tmp/raccoon-scan.json
test -f /usr/share/applications/raccoon.desktop
'''
    try:
        for image in ("ubuntu:24.04", "debian:trixie-slim"):
            command = ["docker", "run", "--rm", "--platform", "linux/" + args.architecture, "-v", str(package.parent) + ":/dist:ro", image, "sh", "-ceu", script, "sh", package.name, expected]
            print("Running clean install on " + image, flush=True)
            result = subprocess.run(command)
            checks.append({"image": image, "passed": result.returncode == 0})
            if result.returncode:
                raise SystemExit(f"Clean install failed on {image}")
    finally:
        receipt = package.parent / "clean-install.json"
        receipt.write_text(json.dumps({"architecture": args.architecture, "checks": checks, "github_ci_used": False}, indent=2) + "\n")


if __name__ == "__main__":
    main()
