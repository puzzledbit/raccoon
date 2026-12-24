"""Shared local packaging helpers; no credentials or publication."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def run(args, capture=False):
    return subprocess.run([str(arg) for arg in args], check=True, text=True,
                          capture_output=capture)


def checksum(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    path.with_name(path.name + ".sha256").write_text(f"{digest.hexdigest()}  {path.name}\n")
    return digest.hexdigest()


def version_of(binary):
    output = run([binary, "--version"], capture=True).stdout.strip()
    match = re.fullmatch(r"raccoon (\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?)", output)
    if not match:
        raise ValueError("The selected binary does not report a Raccoon version")
    expected = tomllib.loads((ROOT / "Cargo.toml").read_text())["workspace"]["package"]["version"]
    if match[1] != expected:
        raise ValueError(f"Binary version {match[1]} differs from source {expected}; rebuild first")
    return expected


def install_artifact(source, target, replace):
    if target.exists() and not replace:
        raise ValueError(f"Output already exists: {target}; use --replace for generated artifacts")
    if target.is_dir():
        shutil.rmtree(target)
    elif target.exists():
        target.unlink()
    shutil.move(str(source), str(target))


def binary_arch(binary):
    if sys.platform == "darwin":
        arch = run(["lipo", "-archs", binary], capture=True).stdout.strip().replace(" ", "-")
        if arch not in ("arm64", "x86_64", "arm64-x86_64", "x86_64-arm64"):
            raise ValueError(f"Unsupported executable architecture: {arch}")
        return arch
    with binary.open("rb") as stream:
        header = stream.read(20)
    if len(header) < 20 or header[:5] != b"\x7fELF\x02" or header[5] not in (1, 2):
        raise ValueError("Expected a 64-bit ELF executable")
    machine = int.from_bytes(header[18:20], "little" if header[5] == 1 else "big")
    if machine not in (62, 183):
        raise ValueError("Unsupported ELF architecture")
    return {62: "x86_64", 183: "arm64"}[machine]


def cli_archive(binary, version, work):
    arch = binary_arch(binary)
    operating_system = "macos" if sys.platform == "darwin" else "linux"
    archive = work / f"raccoon-{version}-{operating_system}-{arch}.tar.gz"
    with tarfile.open(archive, "w:gz") as output:
        for name in ("LICENSE-MIT", "LICENSE-APACHE"):
            output.add(ROOT / name, arcname=name)
        output.add(binary, arcname="raccoon")
    return archive
