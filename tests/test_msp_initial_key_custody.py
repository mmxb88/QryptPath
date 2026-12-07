"""Native DPAPI key custody with real SQLCipher stores; synthetic data only."""
import os
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from qryptpath.msp_empty_state import initialize, verify_initial
from qryptpath.msp_initial_key_custody import create, load, MAGIC, NAME
from qryptpath.msp_windows_dpapi import transform

@unittest.skipUnless(os.name == "nt", "native Windows DPAPI required")
class KeyCustody(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).absolute()
        self.vault = root / "keys"
        self.state = root / "state"
        self.vault.mkdir()
        self.state.mkdir()

    def test_real_reopen_in_fresh_process(self):
        keys = create(self.vault, authorized=True)
        self.assertEqual(len(set(keys)), 3)
        self.assertEqual(keys, load(self.vault))
        raw = (self.vault / NAME).read_bytes()
        self.assertTrue(raw.startswith(MAGIC))
        for key in keys:
            self.assertNotIn(key, raw)
        initialize(self.state, *keys, "owner", secrets.token_urlsafe(32), authorized=True)
        del keys
        code = (
            "import sys; from pathlib import Path; "
            "from qryptpath.msp_initial_key_custody import load; "
            "from qryptpath.msp_empty_state import verify_initial; "
            "r=verify_initial(Path(sys.argv[2]), *load(Path(sys.argv[1])), 'owner'); "
            "assert r['tenants']==0 and r['audit_events']==0 and not r['service_started']; "
            "print('FRESH_PROCESS_KEYSET_REOPEN_OK')"
        )
        result = subprocess.run([sys.executable, "-B", "-c", code, str(self.vault), str(self.state)],
                                capture_output=True, text=True, timeout=30, check=True)
        self.assertIn("FRESH_PROCESS_KEYSET_REOPEN_OK", result.stdout)
        self.assertEqual(set(p.name for p in self.vault.iterdir()), {NAME})

    def test_no_consent_or_overwrite(self):
        with self.assertRaises(PermissionError):
            create(self.vault)
        self.assertEqual(list(self.vault.iterdir()), [])
        keys = create(self.vault, authorized=True)
        raw = (self.vault / NAME).read_bytes()
        with self.assertRaises(FileExistsError):
            create(self.vault, authorized=True)
        self.assertEqual((self.vault / NAME).read_bytes(), raw)
        self.assertEqual(load(self.vault), keys)

    def test_invalid_and_corrupted_envelopes(self):
        create(self.vault, authorized=True)
        path = self.vault / NAME
        raw = path.read_bytes()
        for bad in (secrets.token_bytes(96), raw[:-1], MAGIC + transform(b"wrong-role-layout", True)):
            path.write_bytes(bad)
            with self.assertRaises((ValueError, OSError)):
                load(self.vault)
            with self.assertRaises(FileExistsError):
                create(self.vault, authorized=True)
            self.assertEqual(path.read_bytes(), bad)

    def test_nonempty_destination_preserved(self):
        keep = self.vault / "keep"
        keep.write_bytes(b"preserve")
        with self.assertRaises(FileExistsError):
            create(self.vault, authorized=True)
        self.assertEqual(keep.read_bytes(), b"preserve")
        self.assertFalse((self.vault / NAME).exists())

if __name__ == "__main__":
    unittest.main(verbosity=2)
