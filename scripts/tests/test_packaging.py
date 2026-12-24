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
sys.path.insert(0, str(SCRIPTS))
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

    def test_preview_signing_uses_only_an_ad_hoc_identity(self):
        with patch.object(package, "run") as command:
            package.ad_hoc_sign(Path("local.app"))
        self.assertEqual(command.call_args_list[0].args[0], ["codesign", "--force", "--sign", "-", Path("local.app")])

    def test_cli_archive_preserves_binary_without_apple_credentials(self):
        from contextlib import redirect_stdout
        spec = importlib.util.spec_from_file_location("package_cli", SCRIPTS / "package-cli.py")
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / "raccoon"
            data = b"\x7fELF\x02\x01" + b"\0" * 12 + (183).to_bytes(2, "little")
            binary.write_bytes(data)
            binary.chmod(0o755)
            output = root / "output"
            with patch.object(sys, "argv", ["package-cli.py", "--binary", str(binary), "--output", str(output)]), patch.object(sys, "platform", "linux"), patch.object(cli, "version_of", return_value="0.3.0"), patch.object(cli, "run") as command, patch.dict(os.environ, RACCOON_SIGN_IDENTITY="must-not-use", RACCOON_NOTARY_PROFILE="must-not-use"), redirect_stdout(io.StringIO()):
                cli.main()
            self.assertEqual(command.call_args_list[0].args[0], [binary.resolve(), "--help"])
            self.assertEqual(command.call_count, 1)
            receipt = json.loads((output / "cli-release.json").read_text())
            self.assertFalse(receipt["apple_account_used"])
            self.assertFalse(receipt["notarization_requested"])
            archive = output / "raccoon-0.3.0-linux-arm64.tar.gz"
            with tarfile.open(archive) as packed:
                self.assertEqual(set(packed.getnames()), {"raccoon", "LICENSE-MIT", "LICENSE-APACHE"})
                self.assertEqual(packed.extractfile("raccoon").read(), data)
            self.assertEqual(binary.read_bytes(), data)

    def test_source_packaging_refuses_uncommitted_inputs(self):
        spec = importlib.util.spec_from_file_location("package_cli", SCRIPTS / "package-cli.py")
        cli = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cli)
        with patch.object(cli.subprocess, "check_output", return_value=b" M README.md\n"), self.assertRaisesRegex(ValueError, "clean committed"):
            cli.source_archive("0.3.0", Path("unused"))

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
