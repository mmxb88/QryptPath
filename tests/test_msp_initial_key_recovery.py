"""Real SQLCipher and DPAPI, offline portable key envelope, synthetic data only."""
import secrets
import tempfile
import unittest
from pathlib import Path

from qryptpath.msp_empty_state import initialize, verify_initial
from qryptpath.msp_initial_key_custody import create, load, NAME
from qryptpath.msp_initial_key_recovery import export_recovery, read_recovery, restore_initial, RECOVERY_NAME

class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name).absolute()
        self.vault, self.state, self.archive, self.destination = (root/n for n in ("vault","state","archive","destination"))
        for p in (self.vault,self.state,self.archive,self.destination):
            p.mkdir()
        self.keys = create(self.vault, authorized=True)
        self.recovery_key = secrets.token_bytes(32)
        initialize(self.state, *self.keys, "owner", secrets.token_urlsafe(32), authorized=True)

    def export(self):
        export_recovery(self.vault, self.archive, self.recovery_key, authorized=True)

    def restore(self, key=None):
        return restore_initial(self.archive,self.destination,self.state,self.recovery_key if key is None else key,"owner",authorized=True)

    def test_roundtrip_without_original_vault(self):
        self.export()
        raw=(self.archive/RECOVERY_NAME).read_bytes()
        for key in (*self.keys,self.recovery_key):
            self.assertNotIn(key,raw)
        (self.vault/NAME).unlink()  # disposable test fixture only
        self.assertEqual(read_recovery(self.archive,self.recovery_key),self.keys)
        self.assertEqual(self.restore(),verify_initial(self.state,*self.keys,"owner"))
        self.assertEqual(load(self.destination),self.keys)
        self.assertEqual((self.archive/RECOVERY_NAME).read_bytes(),raw)

    def test_wrong_key_tamper_and_no_output(self):
        self.export()
        with self.assertRaises(PermissionError):
            self.restore(secrets.token_bytes(32))
        path=self.archive/RECOVERY_NAME
        raw=path.read_bytes()
        path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
        with self.assertRaises(PermissionError):
            self.restore()
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_noninitial_or_wrong_database_refused(self):
        self.export()
        marker=self.state/"INITIALIZATION-COMPLETE.json"
        marker.write_bytes(b"{}")
        with self.assertRaises(ValueError):
            self.restore()
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_authorization_and_separation(self):
        with self.assertRaises(PermissionError):
            export_recovery(self.vault,self.archive,self.recovery_key)
        with self.assertRaises(ValueError):
            export_recovery(self.vault,self.vault,self.recovery_key,authorized=True)
        with self.assertRaises(ValueError):
            export_recovery(self.vault,self.archive,self.keys[0],authorized=True)
        self.assertEqual(list(self.archive.iterdir()),[])
        self.export()
        with self.assertRaises(PermissionError):
            restore_initial(self.archive,self.destination,self.state,self.recovery_key,"owner")
        self.assertEqual(list(self.destination.iterdir()),[])

    def test_no_overwrite(self):
        self.export()
        raw=(self.archive/RECOVERY_NAME).read_bytes()
        with self.assertRaises(FileExistsError):
            self.export()
        self.restore()
        existing=(self.destination/NAME).read_bytes()
        with self.assertRaises(FileExistsError):
            self.restore()
        self.assertEqual((self.destination/NAME).read_bytes(),existing)
        self.assertEqual((self.archive/RECOVERY_NAME).read_bytes(),raw)

if __name__ == "__main__":
    unittest.main(verbosity=2)
