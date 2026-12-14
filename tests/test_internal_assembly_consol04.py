import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zipfile

from distribution.assemble_internal_consol04 import assemble
from distribution.verify_internal_consol04 import verify


class InternalAssembly(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "qryptpath").mkdir()
        (self.root / "qryptpath/a.py").write_bytes(b"x = 1\n")
        (self.root / "qryptpath/b.py").write_bytes(b"x = 2\n")
        self.anchor = "a" * 40

    def test_reproducible_and_exact(self):
        paths = ["qryptpath/a.py", "qryptpath/b.py"]
        one, two = [self.root / name for name in ("one.zip", "two.zip")]
        assemble(self.root, paths, one, self.anchor)
        assemble(self.root, list(reversed(paths)), two, self.anchor)
        self.assertEqual(one.read_bytes(), two.read_bytes())
        self.assertEqual(verify(one), 2)
        with zipfile.ZipFile(one) as archive:
            self.assertIsNone(archive.testzip())
            manifest = json.loads(archive.read("assembly/source-manifest.json"))
            sbom = json.loads(archive.read("assembly/sbom.cdx.json"))
            self.assertEqual(manifest["base_git_commit"], self.anchor)
            self.assertIsNone(manifest["candidate_git_commit"])
            self.assertEqual(set(archive.namelist()), set(paths + [
                "assembly/source-manifest.json", "assembly/sbom.cdx.json"]))
            for row, component in zip(manifest["sources"], sbom["metadata"]["component"]["components"], strict=True):
                data = archive.read(row["path"])
                self.assertEqual(row["size"], len(data))
                actual = hashlib.sha256(data).hexdigest()
                self.assertEqual(row["sha256"], actual)
                self.assertEqual(component["hashes"][0]["content"], actual)
            self.assertEqual(sbom["compositions"][0]["aggregate"], "incomplete")
        with self.assertRaises(FileExistsError):
            assemble(self.root, paths, one, self.anchor)

    def test_detects_content_substitution(self):
        original = self.root / "original.zip"
        tampered = self.root / "tampered.zip"
        assemble(self.root, ["qryptpath/a.py"], original, self.anchor)
        with zipfile.ZipFile(original) as source, zipfile.ZipFile(tampered, "w") as target:
            for name in source.namelist():
                target.writestr(name, b"x = 2\n" if name == "qryptpath/a.py" else source.read(name))
        with self.assertRaisesRegex(ValueError, "manifest differ"):
            verify(tampered)

    def test_refuses_invalid_paths(self):
        for entries in ([], ["./qryptpath/a.py"], ["qryptpath/../qryptpath/a.py"],
                        ["/qryptpath/a.py"], ["qryptpath/a.py", "qryptpath/A.py"],
                        ["qryptpath/a.exe"], ["qryptpath/a. /b.py"]):
            with self.subTest(entries=entries), self.assertRaises(ValueError):
                assemble(self.root, entries, self.root / "bad.zip", self.anchor)
        self.assertFalse((self.root / "bad.zip").exists())

    def test_refuses_symlinks(self):
        link = self.root / "qryptpath/link.py"
        link.symlink_to("a.py")
        with self.assertRaises(ValueError):
            assemble(self.root, ["qryptpath/link.py"], self.root / "bad.zip", self.anchor)


if __name__ == "__main__":
    unittest.main()
