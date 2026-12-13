import hashlib
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from stage import EXPECTED_PTH, read_payload


class RuntimePreflight(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory(prefix="qryptpath-stage-fixture-")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.manifest = self.root / "manifest.txt"
        self.files = {
            "runtime/python.exe": b"fixture, never launched",
            "runtime/python314._pth": ("\n".join(EXPECTED_PTH) + "\n").encode("ascii"),
            "runtime/python314.zip": b"fixture",
            "vendor/cryptography/__init__.py": b"fixture",
        }
        self.write()

    def write(self):
        rows = []
        for name, payload in self.files.items():
            file = self.root / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(payload)
            rows.append(f"{hashlib.sha256(payload).hexdigest()}  {name}\n")
        self.manifest.write_text("".join(rows), encoding="ascii")
        self.digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()

    def read(self):
        return dict(read_payload(self.root, self.manifest, self.digest))

    def test_exact_files(self):
        self.assertEqual(self.read(), self.files)

    def test_manifest_hash_mismatch(self):
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "manifest SHA-256"):
            self.read()

    def test_runtime_binary_digest_mismatch(self):
        (self.root / "runtime/python.exe").write_bytes(b"different fixture")
        with self.assertRaisesRegex(ValueError, "runtime/vendor SHA-256"):
            self.read()

    def test_preflight_refuses_extra_module(self):
        (self.root / "vendor/unmanifested.py").write_bytes(b"fixture")
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.read()

    def test_path_policy_cannot_add_site(self):
        self.files["runtime/python314._pth"] += b"import site\n"
        self.write()
        with self.assertRaisesRegex(ValueError, "import-path policy"):
            self.read()


if __name__ == "__main__":
    unittest.main(verbosity=2)
