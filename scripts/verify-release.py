#!/usr/bin/env python3
"""Run release checks locally; never dispatches GitHub Actions or publishes."""
import argparse
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


class Checks:
    def __init__(self, output):
        self.output = output.resolve()
        self.output.mkdir(parents=True, exist_ok=True)
        self.results = []

    def run(self, name, args, env=None, cwd=ROOT, input_data=None):
        log = self.output / (name + ".log")
        print(f"Running {name}: " + " ".join(map(str, args)), flush=True)
        started = time.monotonic()
        with log.open("wb") as stream:
            result = subprocess.run(list(map(str, args)), cwd=cwd, env=env,
                                    input=input_data, stdout=stream, stderr=subprocess.STDOUT)
        self.results.append({"name": name, "passed": result.returncode == 0,
                             "exit_code": result.returncode,
                             "seconds": round(time.monotonic() - started, 2), "log": log.name})
        if result.returncode:
            print(log.read_text(errors="replace")[-8000:], file=sys.stderr)
            raise RuntimeError(f"{name} failed; see {log}")

    def receipt(self, source, failure=None):
        result = {"at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  "platform": platform.platform(), "architecture": platform.machine(),
                  "github_ci_used": False, "source": source, "checks": self.results,
                  "passed": failure is None, "failure": failure}
        (self.output / "verification.json").write_text(json.dumps(result, indent=2) + "\n")


def source_files():
    result = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                            cwd=ROOT, check=True, capture_output=True).stdout
    allowed = {".gitattributes", ".gitignore", "Cargo.toml", "Cargo.lock", "deny.toml", "README.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE-MIT", "LICENSE-APACHE"}
    files = []
    for raw in result.split(b"\0"):
        if not raw:
            continue
        name = os.fsdecode(raw)
        path = Path(name)
        if name not in allowed and path.parts[0] not in ("crates", "scripts", "docs"):
            continue
        if "__pycache__" in path.parts or path.name.startswith(".env") or path.suffix in (".p12", ".p8", ".key", ".pem"):
            continue
        if (ROOT / path).is_file():
            files.append(path)
    return sorted(set(files))


def source_state(files):
    digest = hashlib.sha256()
    for path in files:
        digest.update(os.fsencode(str(path)) + b"\0")
        digest.update((ROOT / path).read_bytes())
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT))
    return {"revision": revision, "dirty": dirty, "input_sha256": digest.hexdigest()}


def native(checks, system_trash=False):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    env.pop("RACCOON_HOME", None)
    cache = checks.output / "module-cache"
    cache.mkdir(exist_ok=True)
    env.setdefault("CLANG_MODULE_CACHE_PATH", str(cache))
    env.setdefault("SWIFT_MODULECACHE_PATH", str(cache))
    checks.run("format", ["cargo", "fmt", "--all", "--check"], env)
    for label, flags in (("default", []), ("minimal", ["--no-default-features"])):
        checks.run("clippy-" + label, ["cargo", "clippy", "--workspace", "--all-targets", "--locked", *flags, "--", "-D", "warnings"], env)
        # Sequential variants: integration tests share target/debug/raccoon.
        checks.run("test-" + label, ["cargo", "test", "--workspace", "--locked", *flags], env)
    checks.run("browser", ["node", "--test", "crates/raccoon-web/tests/clean-rows.test.cjs"], env)
    checks.run("packaging-tests", ["python3", "-m", "unittest", "discover", "-s", "scripts/tests"], env)
    checks.run("release-build", ["cargo", "build", "--release", "--locked", "-p", "raccoon-cli", "--no-default-features", "--features", "web"], env)
    checks.run("cli-package", ["python3", "scripts/package-cli.py", "--output", checks.output / "artifacts", "--replace"], env)
    checks.run("cli-smoke", ["cargo", "run", "--locked", "-p", "raccoon-core", "--example", "release-smoke"], env)
    if system_trash:
        checks.run("system-trash-smoke", ["cargo", "run", "--locked", "-p", "raccoon-core", "--example", "release-smoke", "--", "--system-trash"], env)


def linux_inside(checks):
    native(checks, system_trash=True)
    checks.run("msrv-1.89", ["cargo", "+1.89.0", "build", "--workspace", "--locked", "--target-dir", "target-msrv"])
    checks.run("dependencies", ["cargo", "deny", "check"])
    artifacts = checks.output / "artifacts"
    artifacts.mkdir(exist_ok=True)
    checks.run("linux-launcher-package", ["python3", "scripts/package-desktop.py", "--output", artifacts, "--replace"])
    checks.run("debian-package", ["bash", "scripts/build-deb.sh", "target/release/raccoon", artifacts])
    checks.run("portable-install", ["python3", "scripts/test-portable-install.py", artifacts])


def linux(checks, files, source, architectures):
    endpoint = subprocess.check_output(["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"], text=True).strip()
    if not endpoint.startswith("unix://") or os.environ.get("DOCKER_HOST"):
        raise RuntimeError("Local Linux verification requires a local Unix Docker context and no DOCKER_HOST override")
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for path in files:
            archive.add(ROOT / path, arcname=str(path), recursive=False)
    for architecture in architectures:
        if architecture not in ("arm64", "amd64"):
            raise ValueError("Linux architectures must be arm64 or amd64")
        image = "raccoon-release-local:0.3-" + architecture
        checks.run("linux-image-" + architecture, ["docker", "build", "--platform", "linux/" + architecture,
                    "-t", image, "-f", "scripts/release/Dockerfile", "scripts/release"])
        work = "raccoon-release-work-03-" + architecture
        cache = "raccoon-release-cargo-03-" + architecture
        mounts = ["-v", work + ":/work", "-v", cache + ":/cache/cargo"]
        output = checks.output / ("linux-" + architecture)
        output.mkdir(exist_ok=True)
        command = ["docker", "run", "--rm", "-i", "--platform", "linux/" + architecture,
                   "--user", "1000:1000", *mounts, "-v", str(output) + ":/output",
                   "-e", "HOME=/work/.home", "-e", "RACCOON_SOURCE_STATE=" + json.dumps(source), image,
                   "sh", "-ceu", 'find /work -mindepth 1 -maxdepth 1 ! -name target ! -name target-msrv ! -name .home -exec rm -rf -- {} +; tar -xf - -C /work; mkdir -p /work/.home; python3 scripts/verify-release.py --inside-linux --output /output']
        checks.run("linux-checks-" + architecture, command, input_data=stream.getvalue())
        checks.run("linux-install-" + architecture, ["python3", "scripts/test-debian-install.py", output / "artifacts", "--architecture", architecture])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--matrix", choices=("native", "linux", "all"), default="all")
    parser.add_argument("--architectures", default="arm64,amd64")
    parser.add_argument("--output", type=Path, default=ROOT / "dist/verification")
    parser.add_argument("--allow-dirty", action="store_true", help="Validate development input; receipt records its digest and dirty state")
    parser.add_argument("--system-trash", action="store_true", help="Opt-in native acceptance test using newly generated files only")
    parser.add_argument("--inside-linux", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    checks = Checks(args.output)
    source = {}
    failure = None
    completed = False
    checks.receipt(source, "Verification in progress")
    try:
        if args.inside_linux:
            source = json.loads(os.environ["RACCOON_SOURCE_STATE"])
            linux_inside(checks)
        else:
            files = source_files()
            source = source_state(files)
            if source["dirty"] and not args.allow_dirty:
                raise RuntimeError("Release inputs have uncommitted edits; commit first or use --allow-dirty for a development check")
            if args.matrix in ("native", "all"):
                native(checks, args.system_trash)
            if args.matrix in ("linux", "all"):
                linux(checks, files, source, args.architectures.split(","))
            if args.matrix in ("native", "all") and source_state(source_files())["input_sha256"] != source["input_sha256"]:
                raise RuntimeError("Source inputs changed during verification; rerun on stable inputs")
        completed = True
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
        failure = str(error) or type(error).__name__
    finally:
        checks.receipt(source, failure if failure is not None else None if completed else "Verification did not complete")
    if failure:
        parser.exit(1, failure + "\n")
    print(checks.output / "verification.json")


if __name__ == "__main__":
    main()
