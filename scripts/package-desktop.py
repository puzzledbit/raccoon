#!/usr/bin/env python3
"""Build a local, unsigned macOS app or Linux desktop entry. No installation."""
import os
from pathlib import Path
import plistlib
import shutil
import sys

root = Path(__file__).resolve().parents[1]
binary = root / "target/release/raccoon"
if not binary.is_file():
    sys.exit("Build first: cargo build --release --locked -p raccoon-cli")
output = root / "dist"
output.mkdir(exist_ok=True)
if sys.platform == "darwin":
    app = output / "Raccoon.app/Contents"
    (app / "MacOS").mkdir(parents=True, exist_ok=True)
    shutil.copy2(binary, app / "MacOS/raccoon")
    launcher = app / "MacOS/launch"
    launcher.write_text('#!/bin/sh\nexec "$(dirname "$0")/raccoon" desktop\n')
    launcher.chmod(0o755)
    with (app / "Info.plist").open("wb") as f:
        plistlib.dump({"CFBundleIdentifier":"dev.puzzledbit.raccoon", "CFBundleName":"Raccoon", "CFBundleExecutable":"launch", "CFBundlePackageType":"APPL", "LSUIElement":False, "NSHighResolutionCapable":True},f)
    print(output / "Raccoon.app")
else:
    shutil.copy2(binary, output / "raccoon")
    entry = output / "raccoon.desktop"
    entry.write_text('[Desktop Entry]\nType=Application\nName=Raccoon\nComment=Review disk usage and clean up files\nExec="' + str(output / "raccoon").replace('"','\\"') + '" desktop\nTerminal=false\nCategories=Utility;System;\n')
    print(entry)
