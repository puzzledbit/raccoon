"""Source formula integrity checks without installing into the user's Homebrew."""
import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import tempfile
import unittest

SCRIPTS = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("homebrew_formula", SCRIPTS / "generate-homebrew-formula.py")
formula = importlib.util.module_from_spec(spec)
spec.loader.exec_module(formula)


class SourceFormulaTests(unittest.TestCase):
    def archive(self, root, *, version="0.3.0", extra=None):
        archive = root / "raccoon-0.3.0-source.tar.gz"
        files = {"Cargo.toml": f'[workspace.package]\nversion="{version}"\n'.encode(),
                 "Cargo.lock": b"version = 4\n", "crates/raccoon-cli/Cargo.toml": b"[package]\n",
                 "LICENSE-MIT": b"MIT fixture", "LICENSE-APACHE": b"Apache fixture"}
        with tarfile.open(archive, "w:gz") as package:
            for name, data in files.items():
                member = tarfile.TarInfo("raccoon-0.3.0/" + name)
                member.size = len(data)
                package.addfile(member, io.BytesIO(data))
            if extra:
                package.addfile(extra)
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        archive.with_name(archive.name + ".sha256").write_text(f"{digest}  {archive.name}\n")
        return archive, digest

    def test_accepts_matching_source_and_rejects_checksum_tampering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            archive, digest = self.archive(root)
            self.assertEqual(formula.verified_source_sha256(root, "0.3.0"), digest)
            archive.write_bytes(archive.read_bytes() + b"modified")
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                formula.verified_source_sha256(root, "0.3.0")

    def test_rejects_source_version_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.archive(root, version="0.2.0")
            with self.assertRaisesRegex(ValueError, "version differs"):
                formula.verified_source_sha256(root, "0.3.0")

    def test_rejects_traversal_and_symlinks(self):
        for name, link in (("../outside", False), ("raccoon-0.3.0/link", True)):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                member = tarfile.TarInfo(name)
                if link:
                    member.type = tarfile.SYMTYPE
                    member.linkname = "../../outside"
                self.archive(root, extra=member)
                with self.assertRaisesRegex(ValueError, "Unsafe"):
                    formula.verified_source_sha256(root, "0.3.0")
