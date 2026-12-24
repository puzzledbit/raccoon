#!/usr/bin/env python3
"""Smoke-test a generated Linux archive in a temporary user-local install."""
import os
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
import tempfile

def extract_release(archive, destination):
    """Only our bounded, regular-file release layout; works on Python 3.11."""
    members = archive.getmembers()
    if len(members) > 64 or sum(member.size for member in members) > 512 * 1024 * 1024:
        raise ValueError("Release archive exceeds expected limits")
    for member in members:
        path = PurePosixPath(member.name)
        if path.is_absolute() or ".." in path.parts or not path.parts or not (member.isdir() or member.isfile()):
            raise ValueError("Unsafe release archive entry")
    for member in members:
        target = destination.joinpath(*PurePosixPath(member.name).parts)
        if member.isdir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.extractfile(member) as source, target.open("xb") as output:
                shutil.copyfileobj(source, output)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)


def main():
    artifacts = Path(sys.argv[1])
    archives = list(artifacts.glob("raccoon-*-linux-*-desktop.tar.gz"))
    if len(archives) != 1:
        raise SystemExit("Expected exactly one portable Linux archive")
    with tempfile.TemporaryDirectory(prefix="raccoon-install-") as directory:
        root = Path(directory)
        with tarfile.open(archives[0]) as archive:
            extract_release(archive, root / "extract")
        package = next((root / "extract").iterdir())
        home = root / "home with spaces"
        home.mkdir()
        env = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"))
        subprocess.run(["python3", package / "install-desktop.py"], env=env, check=True)
        installed = home / ".local/bin/raccoon"
        subprocess.run([installed, "--version"], env=env, check=True)
        subprocess.run(["desktop-file-validate", home / ".local/share/applications/raccoon.desktop"], check=True)
        env["RACCOON_HOME"] = str(home)
        subprocess.run([installed, "scan", home, "--json"], env=env, check=True, stdout=subprocess.DEVNULL)
        assert (home / ".local/share/applications/raccoon.desktop").is_file()
        packages = list(artifacts.glob("raccoon_*.deb"))
        if len(packages) != 1:
            raise SystemExit("Expected exactly one Debian package")
        debian = root / "debian"
        subprocess.run(["dpkg-deb", "--extract", packages[0], debian], check=True)
        subprocess.run([debian / "usr/bin/raccoon", "--version"], env=env, check=True)
        subprocess.run(["desktop-file-validate", debian / "usr/share/applications/raccoon.desktop"], check=True)
    print("Portable desktop installation verified in a temporary home")


if __name__ == "__main__":
    main()
