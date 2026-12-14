import csv
import os
from pathlib import Path
import tempfile
import unittest

from distribution.normalize_vendor_consol07 import ALLOWLIST, digest, normalize


class StagingContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.vendor = self.root / "vendor"
        self.bin = self.vendor / "bin"
        self.bin.mkdir(parents=True)
        for owner, name in ALLOWLIST.items():
            exe = self.bin / name
            exe.write_bytes(b"not a real binary; fixture for " + name.encode())
            record = self.vendor / owner / "RECORD"
            record.parent.mkdir()
            with record.open("w", encoding="utf-8", newline="") as stream:
                csv.writer(stream).writerows([
                    ["../../Scripts/" + name, *digest(exe)],
                    [owner + "/RECORD", "", ""],
                    ["A,file.py", "sha256=abc", "3"],
                ])
        (self.bin / "keep.exe").write_bytes(b"other content")

    def snapshot(self):
        return {file.relative_to(self.root): file.read_bytes()
                for file in self.root.rglob("*") if file.is_file()}

    def test_only_allowlisted_wrappers_and_rows_change(self):
        before = self.snapshot()
        self.assertEqual(2, normalize(self.root))
        for owner, name in ALLOWLIST.items():
            del before[Path("vendor/bin") / name]
            record = Path("vendor") / owner / "RECORD"
            before[record] = before[record].split(b"\r\n", 1)[1]
        self.assertEqual(before, self.snapshot())

    def test_refuses_sealed_payload(self):
        (self.root / "payload-sha256.json").write_text("{}")
        self.assert_unchanged(ValueError)

    def test_refuses_digest_mismatch(self):
        (self.bin / "normalizer.exe").write_bytes(b"unexpected")
        self.assert_unchanged(ValueError)

    def test_refuses_wrong_owner(self):
        (self.vendor / "cffi-2.1.1.dist-info").rename(self.vendor / "wrong.dist-info")
        self.assert_unchanged(ValueError)

    def test_refuses_duplicate_ownership(self):
        record = self.vendor / "third.dist-info" / "RECORD"
        record.parent.mkdir()
        record.write_bytes((self.vendor / "cffi-2.1.1.dist-info" / "RECORD").read_bytes())
        self.assert_unchanged(ValueError)

    def test_refuses_nonmatching_path(self):
        record = self.vendor / "cffi-2.1.1.dist-info" / "RECORD"
        record.write_bytes(record.read_bytes().replace(b"../../Scripts/", b"arbitrary/"))
        self.assert_unchanged(ValueError)

    def test_refuses_hard_linked_record(self):
        record = self.vendor / "charset_normalizer-3.5.3.dist-info" / "RECORD"
        os.link(record, self.root / "other-record")
        self.assert_unchanged(ValueError)

    def test_refuses_missing_file(self):
        (self.bin / "normalizer.exe").unlink()
        self.assert_unchanged(FileNotFoundError)

    def assert_unchanged(self, error):
        before = self.snapshot()
        with self.assertRaises(error):
            normalize(self.root)
        self.assertEqual(before, self.snapshot())


if __name__ == "__main__":
    unittest.main()
