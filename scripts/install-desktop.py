#!/usr/bin/env python3
"""Install a portable Linux release in a stable user-local location."""
import argparse
import os
from pathlib import Path
import shutil
import tempfile


def desktop_quote(value):
    value = str(value).replace("%", "%%").replace("\\", "\\\\\\\\")
    for character in ('"', '$', '`'):
        value = value.replace(character, "\\\\" + character)
    return '"' + value + '"'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prefix", type=Path, default=Path.home() / ".local")
    parser.add_argument("--replace", action="store_true")
    args = parser.parse_args()
    binary = args.prefix.resolve() / "bin/raccoon"
    applications = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "applications"
    entry = applications / "raccoon.desktop"
    if (binary.exists() or entry.exists()) and not args.replace:
        parser.error("Raccoon is already installed here; use --replace to update it")
    source = Path(__file__).resolve().parent / "bin/raccoon"
    if not source.is_file():
        parser.error("Run this installer from the extracted Raccoon release folder")
    binary.parent.mkdir(parents=True, exist_ok=True)
    applications.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix=".raccoon-install-", dir=binary.parent, delete=False) as stream:
        temporary = Path(stream.name)
    try:
        shutil.copy2(source, temporary)
        temporary.chmod(0o755)
        temporary.replace(binary)
    finally:
        temporary.unlink(missing_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", prefix=".raccoon-entry-", dir=applications, delete=False) as stream:
        temporary_entry = Path(stream.name)
        stream.write("[Desktop Entry]\nType=Application\nName=Raccoon\nComment=Review disk usage and clean up personal files\n" +
                     "Exec=" + desktop_quote(binary) + " desktop\n" +
                     "Icon=drive-harddisk\nTerminal=false\nCategories=Utility;System;\n")
    try:
        temporary_entry.replace(entry)
    finally:
        temporary_entry.unlink(missing_ok=True)
    print(f"Installed {binary} and {entry}")
    missing = [name for name in ("zenity", "xdg-open") if not shutil.which(name)]
    if missing:
        print("Install these desktop dependencies with your package manager: " + ", ".join(missing))


if __name__ == "__main__":
    main()
