#!/usr/bin/env python3
"""Disk-full acceptance on a newly generated macOS disk image only."""
import json
import os
from pathlib import Path
import plistlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    print("Running " + " ".join(map(str, args)), flush=True)
    return subprocess.run(list(map(str, args)), check=True, **kwargs)


def main():
    if sys.platform != "darwin":
        raise SystemExit("This disposable-volume check requires macOS")
    with tempfile.TemporaryDirectory(prefix="raccoon-release-volume-") as directory:
        root = Path(directory).resolve()
        run(["cargo", "build", "--locked", "-p", "raccoon-core", "--example", "release-smoke"], cwd=ROOT)
        image, mount = root / "generated.dmg", root / "mount"
        mount.mkdir()
        run(["hdiutil", "create", "-quiet", "-size", "32m", "-fs", "HFS+", "-volname", "RaccoonReleaseTest", image])
        mounted = False
        try:
            reply = run(["hdiutil", "attach", "-nobrowse", "-mountpoint", mount, "-plist", image], capture_output=True)
            mounted = True
            info = plistlib.loads(reply.stdout)
            if not any(Path(item.get("mount-point", "/")) == mount for item in info["system-entities"]):
                raise RuntimeError("Disposable image did not mount at the expected path")
            (mount / ".raccoon-release-test-volume").write_text("Generated release test volume\n")
            handshake = root / "handshake"
            handshake.mkdir()
            (handshake / ".raccoon-release-handshake").touch()
            worker = subprocess.Popen([ROOT / "target/debug/examples/release-smoke", "--disconnect-destination", mount, "--handshake", handshake], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            try:
                deadline = time.monotonic() + 60
                while not (handshake / "ready").is_file():
                    if worker.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Generated archive did not reach disconnect check")
                    time.sleep(0.05)
                run(["hdiutil", "detach", mount])
                mounted = False
                (handshake / "detached").touch()
                output, _ = worker.communicate(timeout=30)
                print(output, flush=True)
                if worker.returncode:
                    raise RuntimeError("Disconnected-copy refusal failed")
            finally:
                if worker.poll() is None:
                    worker.kill()
                worker.wait()
            run(["hdiutil", "attach", "-nobrowse", "-mountpoint", mount, image], capture_output=True)
            mounted = True
            with (mount / "generated-filler").open("wb") as stream:
                while shutil.disk_usage(mount).free > 2 * 1024 * 1024:
                    stream.write(b"\0" * (1024 * 1024))
                    stream.flush()
                    os.fsync(stream.fileno())
            env = dict(os.environ)
            env.pop("RACCOON_HOME", None)
            run(["cargo", "run", "--locked", "-p", "raccoon-core", "--example", "release-smoke", "--", "--full-destination", mount], cwd=ROOT, env=env)
            print(json.dumps({"disk_full": "passed", "disconnected_copy": "passed", "fixture_only": True}))
        finally:
            if mounted:
                run(["hdiutil", "detach", mount])


if __name__ == "__main__":
    main()
