"""Release gates and user-local installation without touching the real home."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("package_desktop", SCRIPTS / "package-desktop.py")
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PackagingTests(unittest.TestCase):
    def test_interrupted_verification_never_leaves_a_passing_receipt(self):
        spec = importlib.util.spec_from_file_location("verify_release", SCRIPTS / "verify-release.py")
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            receipt = output / "verification.json"
            receipt.write_text('{"passed":true}')
            def interrupt(*_):
                self.assertFalse(json.loads(receipt.read_text())["passed"])
                raise KeyboardInterrupt
            state = {"dirty": False, "input_sha256": "fixture", "revision": "fixture"}
            with patch.object(sys, "argv", ["verify-release.py", "--matrix", "native", "--output", str(output)]), patch.object(runner, "source_files", return_value=[]), patch.object(runner, "source_state", return_value=state), patch.object(runner, "native", side_effect=interrupt), self.assertRaises(KeyboardInterrupt):
                runner.main()
            result = json.loads(receipt.read_text())
            self.assertFalse(result["passed"])
            self.assertIn("did not complete", result["failure"])

    def test_archive_architecture_comes_from_executable_headers(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(package.sys, "platform", "linux"):
            binary = Path(directory) / "raccoon"
            for machine, name in ((62, "x86_64"), (183, "arm64")):
                binary.write_bytes(b"\x7fELF\x02\x01" + b"\0" * 12 + machine.to_bytes(2, "little"))
                self.assertEqual(package.binary_arch(binary), name)
            binary.write_bytes(b"not an executable")
            with self.assertRaisesRegex(ValueError, "ELF"):
                package.binary_arch(binary)

    def test_macos_floor_covers_every_architecture_slice(self):
        result = subprocess.CompletedProcess([], 0, "minos 13.0\nminos 14.2\n", "")
        with patch.object(package, "run", return_value=result):
            self.assertEqual(package.minimum_macos(Path("universal")), "14.2")

    def test_portable_extraction_rejects_parent_paths_and_links(self):
        spec = importlib.util.spec_from_file_location("portable_install_test", SCRIPTS / "test-portable-install.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        for name, link in (("../outside", False), ("release/bin/raccoon", True)):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                data = io.BytesIO()
                with tarfile.open(fileobj=data, mode="w") as archive:
                    item = tarfile.TarInfo(name)
                    if link:
                        item.type = tarfile.SYMTYPE
                        item.linkname = "../../outside"
                    else:
                        item.size = 4
                    archive.addfile(item, None if link else io.BytesIO(b"data"))
                data.seek(0)
                with tarfile.open(fileobj=data) as archive, self.assertRaises(ValueError):
                    module.extract_release(archive, root / "extract")
                self.assertFalse((root / "outside").exists())

    def test_notarization_rejection_never_reports_success(self):
        result = subprocess.CompletedProcess([], 0, json.dumps({"status": "Invalid", "id": "test-rejected"}), "")
        with patch.object(package, "run", return_value=result), self.assertRaisesRegex(ValueError, "did not accept"):
            package.notarize(Path("local.zip"), "existing-profile")

    def test_public_mac_package_requires_both_signing_credentials(self):
        from argparse import Namespace
        args = Namespace(release=True, sign_identity=None, notary_profile=None, qa_home=None)
        with self.assertRaisesRegex(ValueError, "requires"):
            package.mac_package(args, Path("unused"), "0.3.0", Path("unused"))

    def test_qa_home_can_never_enter_public_download(self):
        from argparse import Namespace
        args = Namespace(release=True, sign_identity="Developer ID Application: Test", notary_profile="test", qa_home=Path("fixture"))
        with self.assertRaisesRegex(ValueError, "QA home"):
            package.mac_package(args, Path("unused"), "0.3.0", Path("unused"))

    def test_install_update_handles_spaces_without_following_old_temporary_link(self):
        with tempfile.TemporaryDirectory(prefix="raccoon installer ") as directory:
            root = Path(directory).resolve()
            release = root / "release"
            (release / "bin").mkdir(parents=True)
            shutil.copy2(SCRIPTS / "install-desktop.py", release)
            (release / "bin/raccoon").write_bytes(b"new executable")
            home = root / "home with spaces"
            prefix = home / ".local"
            (prefix / "bin").mkdir(parents=True)
            victim = root / "unrelated"
            victim.write_text("keep")
            (prefix / "bin/.raccoon-install").symlink_to(victim)
            env = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(home / ".local/share"))
            command = [sys.executable, str(release / "install-desktop.py")]
            subprocess.run(command, env=env, check=True, capture_output=True)
            self.assertEqual(victim.read_text(), "keep")
            self.assertEqual((prefix / "bin/raccoon").read_bytes(), b"new executable")
            entry = (home / ".local/share/applications/raccoon.desktop").read_text()
            self.assertIn('Exec="' + str(prefix / "bin/raccoon") + '" desktop\n', entry)
            self.assertNotEqual(subprocess.run(command, env=env, capture_output=True).returncode, 0)
            desktop_entry = home / ".local/share/applications/raccoon.desktop"
            desktop_entry.unlink()
            desktop_entry.symlink_to(victim)
            (release / "bin/raccoon").write_bytes(b"updated executable")
            subprocess.run(command + ["--replace"], env=env, check=True, capture_output=True)
            self.assertEqual((prefix / "bin/raccoon").read_bytes(), b"updated executable")
            self.assertEqual(victim.read_text(), "keep")
            self.assertFalse(desktop_entry.is_symlink())


if __name__ == "__main__":
    unittest.main()
