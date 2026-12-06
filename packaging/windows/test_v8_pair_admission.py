import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import v8_pair_admission as a


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.dist = self.base / 'dist'; self.dist.mkdir()
        self.root = self.base / 'root'; self.root.mkdir()
        for role, (_, count, _) in a.ROLES.items():
            p = self.dist / ('QryptPath-MSP-' + role); p.mkdir()
            (p / ('QryptPath-MSP-' + role + '.exe')).write_bytes(b'not executable')
            for i in range(count - 1):
                (p / str(i)).write_bytes(str(i).encode())
        self.plan = a.manifest(self.dist)
        self.path = self.base / 'manifest.json'
        raw = json.dumps(self.plan).encode(); self.path.write_bytes(raw)
        self.digest = hashlib.sha256(raw).hexdigest()

    def test_stage_and_readback(self):
        a.stage(self.dist, self.root, a.load(self.path, self.digest))
        a.verify_installed(self.root, self.plan)

    def test_wrong_digest(self):
        with self.assertRaises(ValueError): a.load(self.path, '0'*64)

    def test_modified_source(self):
        (self.dist / 'QryptPath-MSP-Server' / '0').write_bytes(b'changed')
        with self.assertRaises(ValueError): a.stage(self.dist, self.root, self.plan)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_existing_destination(self):
        p = self.root / 'server'; p.mkdir(); (p / 'keep').write_bytes(b'keep')
        with self.assertRaises(FileExistsError): a.stage(self.dist, self.root, self.plan)
        self.assertEqual((p / 'keep').read_bytes(), b'keep')
        self.assertFalse((self.root / 'frozen').exists())

    def test_partial_copy_cleanup(self):
        with patch.object(a.shutil, 'copytree', side_effect=OSError('synthetic copy error')):
            with self.assertRaises(OSError): a.stage(self.dist, self.root, self.plan)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_installed_tamper(self):
        a.stage(self.dist, self.root, self.plan)
        (self.root / 'server' / '0').write_bytes(b'changed')
        with self.assertRaises(ValueError): a.verify_installed(self.root, self.plan)

    def test_hardlink(self):
        p = self.dist / 'QryptPath-MSP-Client'
        os.link(p / '0', p / 'extra')
        with self.assertRaises(ValueError): a.manifest(self.dist)

    def test_host_gate(self):
        with self.assertRaises(ValueError): a.hosted_root(self.root)


if __name__ == '__main__':
    unittest.main(verbosity=2)
