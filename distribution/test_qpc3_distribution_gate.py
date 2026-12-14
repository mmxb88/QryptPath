"""Synthetic wheel tests; no installation, network or release decisions."""
import hashlib
import io
import stat
from types import SimpleNamespace
import unittest
from zipfile import ZipFile, ZipInfo
from qpc3_distribution_gate import inspect

class MemoryPath:
    def __init__(self, data): self.data = data
    def __truediv__(self, name): return self
    def is_file(self): return True
    def is_symlink(self): return False
    def stat(self): return SimpleNamespace(st_size=len(self.data))
    def open(self, mode): return io.BytesIO(self.data)

def wheel(extra=None, metadata_name="some-pkg"):
    buffer = io.BytesIO()
    with ZipFile(buffer, "w") as handle:
        handle.writestr("some_pkg-1.0.dist-info/METADATA",
             f"Name: {metadata_name}\nVersion: 1.0\nRequires-Dist: dep\nLicense-Expression: MIT\n")
        handle.writestr("some_pkg-1.0.dist-info/licenses/LICENSE", "synthetic license notice")
        handle.writestr("some_pkg/__binding.pyd", b"not native code; synthetic")
        if extra is not None:
            handle.writestr(extra, b"extra")
    return buffer.getvalue()

def pin(data):
    return dict(file="some_pkg-1.0-py3-none-any.whl",sha256=hashlib.sha256(data).hexdigest(),
                name="some-pkg",version="1.0",scope="test-only")

class Inputs(unittest.TestCase):
    def test_inspects_without_unpacking_or_importing_code(self):
        data=wheel()
        result=inspect(MemoryPath(data),pin(data))
        self.assertEqual(result["licenseExpression"],"MIT")
        self.assertEqual(result["requiresDist"],["dep"])
        self.assertEqual(len(result["noticeMembers"]),1)
        self.assertEqual(len(result["nativeBinaryMembers"]),1)
        self.assertEqual(result["scope"],"test-only")

    def test_digest_is_checked_before_inspection(self):
        data=wheel()
        with self.assertRaisesRegex(ValueError,"digest mismatch"):
            inspect(MemoryPath(data+b"modified"),pin(data))

    def test_refuses_bad_identity(self):
        data=wheel(metadata_name="other")
        with self.assertRaisesRegex(ValueError,"identity mismatch"):
            inspect(MemoryPath(data),pin(data))

    def test_refuses_traversal_backslash_and_case_collisions(self):
        for path in ("../outside.dll","some_pkg\\outside.dll","some_pkg/__BINDING.PYD"):
            with self.subTest(path=path):
                data=wheel(path)
                with self.assertRaisesRegex(ValueError,"unsafe or duplicate"):
                    inspect(MemoryPath(data),pin(data))

    def test_refuses_symlink_member(self):
        link=ZipInfo("some_pkg/alias.dll")
        link.create_system=3
        link.external_attr=(stat.S_IFLNK|0o777)<<16
        data=wheel(link)
        with self.assertRaisesRegex(ValueError,"unsafe or duplicate"):
            inspect(MemoryPath(data),pin(data))

if __name__=="__main__":
    unittest.main()
