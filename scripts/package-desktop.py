#!/usr/bin/env python3
"""Build local macOS previews or Linux desktop archives; no Apple account is used."""
import argparse
import json
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from release_artifacts import ROOT, binary_arch, checksum, install_artifact, run, version_of


def ad_hoc_sign(path):
    run(["codesign", "--force", "--sign", "-", path])
    run(["codesign", "--verify", "--deep", "--strict", path])


def minimum_macos(binary):
    output = run(["otool", "-l", binary], capture=True).stdout
    versions = re.findall(r"\bminos\s+(\d+(?:\.\d+)+)", output)
    if not versions:
        raise ValueError("Cannot determine the binary's minimum macOS version")
    return max(versions, key=lambda value: tuple(map(int, value.split("."))))


def mac_package(args, binary, version, work):
    arch = binary_arch(binary)
    app_name = "Raccoon QA" if args.qa_home else "Raccoon Preview"
    app = work / (app_name + ".app")
    contents = app / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    executable = contents / "MacOS/raccoon"
    shutil.copy2(binary, executable)
    executable.chmod(0o755)
    info = {"CFBundleIdentifier": "dev.puzzledbit.raccoon" + (".qa" if args.qa_home else ".preview"),
            "CFBundleName": app_name, "CFBundleDisplayName": app_name,
            "CFBundleExecutable": "raccoon", "CFBundlePackageType": "APPL",
            "CFBundleShortVersionString": version, "CFBundleVersion": version.split("-")[0],
            "LSMinimumSystemVersion": minimum_macos(binary), "NSHighResolutionCapable": True,
            "NSDesktopFolderUsageDescription": "Scan the Desktop folder when you choose it in Raccoon.",
            "NSDocumentsFolderUsageDescription": "Scan Documents when you choose it in Raccoon.",
            "NSDownloadsFolderUsageDescription": "Review downloads you choose to scan in Raccoon.",
            "NSRemovableVolumesUsageDescription": "Copy and verify files on the archive drive you choose.",
            "NSHumanReadableCopyright": "Copyright Vadim Smal. MIT OR Apache-2.0"}
    if args.qa_home:
        home = args.qa_home.resolve()
        if home == Path.home().resolve() or not (home / ".raccoon-qa-home").is_file():
            raise ValueError("QA mode requires a generated fixture with a .raccoon-qa-home marker")
        info["LSEnvironment"] = {"RACCOON_HOME": str(home)}
    with (contents / "Info.plist").open("wb") as stream:
        plistlib.dump(info, stream)
    ad_hoc_sign(executable)
    ad_hoc_sign(app)
    suffix = "-qa" if args.qa_home else "-preview"
    name = f"raccoon-{version}-macos-{arch}{suffix}"
    archive = work / (name + ".zip")
    run(["ditto", "-c", "-k", "--keepParent", app, archive])
    outputs = [archive]
    if args.dmg:
        image_root = work / "image"
        image_root.mkdir()
        run(["ditto", app, image_root / app.name])
        (image_root / "Applications").symlink_to("/Applications")
        dmg = work / (name + ".dmg")
        run(["hdiutil", "create", "-quiet", "-volname", app_name, "-srcfolder", image_root,
             "-format", "UDZO", dmg])
        outputs.append(dmg)
    target = args.output / app.name
    install_artifact(app, target, args.replace)
    return outputs, {"app": target.name, "signed": False, "notarized": False,
                     "kind": "local-preview", "apple_account_used": False}


def linux_package(args, binary, version, work):
    arch = binary_arch(binary)
    name = f"raccoon-{version}-linux-{arch}-desktop"
    folder = work / name
    (folder / "bin").mkdir(parents=True)
    shutil.copy2(binary, folder / "bin/raccoon")
    shutil.copy2(ROOT / "scripts/install-desktop.py", folder / "install-desktop.py")
    for license_name in ("LICENSE-MIT", "LICENSE-APACHE"):
        shutil.copy2(ROOT / license_name, folder / license_name)
    (folder / "README.txt").write_text("Run python3 install-desktop.py to install in ~/.local.\nDesktop launch requires zenity; local previews require xdg-open.\nThe installer does not run Raccoon or request administrator access.\n")
    archive = work / (name + ".tar.gz")
    with tarfile.open(archive, "w:gz") as output:
        output.add(folder, arcname=name)
    return [archive], {"signed": False, "notarized": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/raccoon")
    parser.add_argument("--output", type=Path, default=ROOT / "dist/artifacts")
    parser.add_argument("--qa-home", type=Path, help="Generated fixture home for local native UI checks")
    parser.add_argument("--dmg", action="store_true")
    parser.add_argument("--replace", action="store_true", help="Replace previously generated artifacts")
    args = parser.parse_args()
    try:
        if sys.platform not in ("darwin", "linux"):
            raise ValueError("Desktop packaging supports macOS and Linux only")
        if args.qa_home and sys.platform != "darwin":
            raise ValueError("QA-home bundle mode is supported on macOS only")
        binary = args.binary.resolve(strict=True)
        args.output = args.output.resolve()
        args.output.mkdir(parents=True, exist_ok=True)
        version = version_of(binary)
        run([binary, "desktop", "--help"], capture=True)
        with tempfile.TemporaryDirectory(prefix=".raccoon-package-", dir=args.output) as directory:
            work = Path(directory)
            outputs, receipt = (mac_package if sys.platform == "darwin" else linux_package)(args, binary, version, work)
            receipt.update(version=version, distribution_checks_passed=False, artifacts={})
            for artifact in outputs:
                target = args.output / artifact.name
                install_artifact(artifact, target, args.replace)
                receipt["artifacts"][target.name] = checksum(target)
            receipt_path = args.output / ("macos-preview.json" if sys.platform == "darwin" else "linux-release.json")
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            print(receipt_path)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Packaging failed: {error}\n")


if __name__ == "__main__":
    main()
