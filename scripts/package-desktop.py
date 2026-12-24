#!/usr/bin/env python3
"""Build local desktop downloads. Never publishes or changes a user's install."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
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


def available(path, replace):
    if path.exists() and not replace:
        raise ValueError(f"Output already exists: {path}; use --replace for generated artifacts")


def install_artifact(source, target, replace):
    available(target, replace)
    if target.is_dir():
        shutil.rmtree(target)
    elif target.exists():
        target.unlink()
    shutil.move(str(source), str(target))


def notarize(path, profile):
    reply = run(["xcrun", "notarytool", "submit", path, "--keychain-profile", profile,
                 "--wait", "--output-format", "json"], capture=True)
    result = json.loads(reply.stdout)
    if result.get("status") != "Accepted":
        raise ValueError(f"Apple did not accept notarization (submission {result.get('id', 'unknown')})")
    return result["id"]


def sign(path, identity, release):
    command = ["codesign", "--force", "--sign", identity or "-"]
    if identity:
        command += ["--options", "runtime", "--timestamp"]
    run(command + [path])
    run(["codesign", "--verify", "--deep", "--strict", path])
    if release:
        details = run(["codesign", "-dv", "--verbose=4", path], capture=True).stderr
        if "Authority=Developer ID Application:" not in details:
            raise ValueError("Public downloads require Developer ID Application signing")


def minimum_macos(binary):
    output = run(["otool", "-l", binary], capture=True).stdout
    versions = re.findall(r"\bminos\s+(\d+(?:\.\d+)+)", output)
    if not versions:
        raise ValueError("Cannot determine the binary's minimum macOS version")
    return max(versions, key=lambda value: tuple(map(int, value.split("."))))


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


def mac_package(args, binary, version, work):
    if args.release and (not args.sign_identity or not args.notary_profile):
        raise ValueError("--release requires --sign-identity and --notary-profile (existing keychain profile)")
    if args.release and args.qa_home:
        raise ValueError("A QA home cannot be included in a public release")
    arch = binary_arch(binary)
    app_name = "Raccoon QA" if args.qa_home else "Raccoon" if args.release else "Raccoon Preview"
    app = work / (app_name + ".app")
    contents = app / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    executable = contents / "MacOS/raccoon"
    shutil.copy2(binary, executable)
    executable.chmod(0o755)
    info = {"CFBundleIdentifier": "dev.puzzledbit.raccoon" + (".qa" if args.qa_home else "" if args.release else ".preview"),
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
    sign(executable, args.sign_identity, args.release)
    sign(app, args.sign_identity, args.release)
    submissions = []
    if args.release:
        upload = work / "notarize.zip"
        run(["ditto", "-c", "-k", "--keepParent", app, upload])
        submissions.append(notarize(upload, args.notary_profile))
        run(["xcrun", "stapler", "staple", app])
        run(["xcrun", "stapler", "validate", app])
        run(["spctl", "--assess", "--type", "execute", "--verbose=2", app])
    suffix = "" if args.release else "-qa" if args.qa_home else "-preview"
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
        if args.release:
            sign(dmg, args.sign_identity, False)
            submissions.append(notarize(dmg, args.notary_profile))
            run(["xcrun", "stapler", "staple", dmg])
            run(["xcrun", "stapler", "validate", dmg])
        outputs.append(dmg)
    target = args.output / app.name
    install_artifact(app, target, args.replace)
    return outputs, {"app": target.name, "signed": bool(args.sign_identity),
                     "notarized": args.release, "notary_submissions": submissions}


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


def cli_package(binary, version, work, preview):
    arch = binary_arch(binary)
    operating_system = "macos" if sys.platform == "darwin" else "linux"
    suffix = "-preview" if preview and sys.platform == "darwin" else ""
    archive = work / f"raccoon-{version}-{operating_system}-{arch}{suffix}.tar.gz"
    with tarfile.open(archive, "w:gz") as output:
        for name in ("LICENSE-MIT", "LICENSE-APACHE"):
            output.add(ROOT / name, arcname=name)
        output.add(binary, arcname="raccoon")
    return archive


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=ROOT / "target/release/raccoon")
    parser.add_argument("--output", type=Path, default=ROOT / "dist/artifacts")
    parser.add_argument("--release", action="store_true", help="Require Developer ID and Apple notarization on macOS")
    parser.add_argument("--sign-identity", default=os.environ.get("RACCOON_SIGN_IDENTITY"))
    parser.add_argument("--notary-profile", default=os.environ.get("RACCOON_NOTARY_PROFILE"))
    parser.add_argument("--qa-home", type=Path, help="Generated fixture home for native UI checks; cannot be released")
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
            # Reuse the signed app executable on macOS; never sign the build input in place.
            cli_binary = args.output / receipt["app"] / "Contents/MacOS/raccoon" if sys.platform == "darwin" else binary
            if not args.qa_home:
                outputs.append(cli_package(cli_binary, version, work, not args.release))
            receipt.update(version=version, distribution_checks_passed=args.release, artifacts={})
            for artifact in outputs:
                target = args.output / artifact.name
                install_artifact(artifact, target, args.replace)
                receipt["artifacts"][target.name] = checksum(target)
            receipt_path = args.output / ("macos-release.json" if sys.platform == "darwin" else "linux-release.json")
            receipt_path.write_text(json.dumps(receipt, indent=2) + "\n")
            print(receipt_path)
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Packaging failed: {error}\n")


if __name__ == "__main__":
    main()
