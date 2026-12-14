"""Format-only defensive unit tests; no PE is ever executed."""
import importlib.util
from pathlib import Path
from struct import pack_into
from tempfile import TemporaryDirectory
import unittest

spec = importlib.util.spec_from_file_location("native_imports_consol06",
    Path(__file__).resolve().parents[1]/"distribution/native_imports_consol06.py")
pe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pe)


def fixture():
    b = bytearray(2048)
    b[:2] = b"MZ"
    pack_into("<I",b,0x3c,0x80)
    b[0x80:0x84] = b"PE\0\0"
    pack_into("<H",b,0x86,1)
    pack_into("<H",b,0x94,240)
    opt=0x98
    pack_into("<H",b,opt,0x20b)
    pack_into("<Q",b,opt+24,0x140000000)
    pack_into("<I",b,opt+108,16)
    pack_into("<II",b,opt+112+8,0x1000,40)
    pack_into("<II",b,opt+112+8*13,0x1040,64)
    pack_into("<IIII",b,opt+240+8,0x400,0x1000,0x400,0x400)
    pack_into("<I",b,0x40c,0x1080)
    pack_into("<II",b,0x440,1,0x1090)
    b[0x480:0x48c]=b"KERNEL32.dll"
    b[0x490:0x498]=b"Demo.dll"
    return b


class Parser(unittest.TestCase):
    def test_static_imports_and_candidate_resolution(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/"app.exe").write_bytes(fixture())
            (root/"Demo.dll").write_bytes(b"none")
            result, unparsed = pe.relations(root,["app.exe","Demo.dll"])
            self.assertEqual(result["app.exe"],{"demo.dll":"Demo.dll","kernel32.dll":None})
            self.assertEqual(unparsed,["Demo.dll"])

    def test_bad_rva_and_truncated_input_are_reported(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            wrong=fixture()
            pack_into("<I",wrong,0x40c,0x7fffffff)
            (root/"0.pyd").write_bytes(wrong)
            (root/"1.pyd").write_bytes(b"MZ")
            self.assertEqual(pe.relations(root,["0.pyd","1.pyd"]),({},["0.pyd","1.pyd"]))
