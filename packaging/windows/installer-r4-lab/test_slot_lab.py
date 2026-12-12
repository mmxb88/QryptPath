import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import fixture_pin_ref
import slot_lab as lab


class NativeSlotTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="qryptpath-r8-ntfs-fixture-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.assertEqual(lab.filesystem(self.root), "NTFS")
        (self.root / ".lab-only").write_bytes(lab.MARKER)
        (self.root / "gate.lock").write_bytes(b"\0")
        for label, rank in (("old", 7), ("new", 8)):
            slot = self.root / "apps" / label
            slot.mkdir(parents=True)
            probe = fixture_pin_ref.APP[label]
            (slot / "probe.py").write_bytes(probe)
            (slot / "manifest.json").write_bytes(fixture_pin_ref.wire(
                {"rank": rank, "schema": 3, "probe.py": lab.digest(probe)}))
        self.storage = self.root / "external-ledger"
        self.storage.mkdir()
        self.ledger = self.storage / "ledger.bin"
        self.aead = AESGCM(AESGCM.generate_key(bit_length=256))
        self.write_ledger(b"synthetic generation five")
        (self.root / "head.json").write_bytes(lab.wire({"epoch": 10, "slot": "old"}))

    def write_ledger(self, value):
        nonce = os.urandom(12)
        self.ledger.write_bytes(nonce + self.aead.encrypt(nonce, value, b"r8 fixture schema 3"))

    def read_ledger(self):
        data = self.ledger.read_bytes()
        return self.aead.decrypt(data[:12], data[12:], b"r8 fixture schema 3")

    def child(self, action, target, crash):
        return subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()),
                               "child", str(self.root), action, target, crash],
                              capture_output=True, timeout=10, check=False)

    def test_switch_code_and_switch_back_preserving_post_upgrade_ledger(self):
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-OLD")
        first = self.ledger.read_bytes()
        self.assertEqual(lab.switch(self.root, "upgrade", "new"), {"epoch": 11, "slot": "new"})
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-NEW")
        self.assertEqual(self.ledger.read_bytes(), first)
        self.write_ledger(b"synthetic generation six written after upgrade")
        second = self.ledger.read_bytes()
        before = self.ledger.stat().st_mtime_ns
        self.assertEqual(lab.switch(self.root, "rollback", "old"), {"epoch": 12, "slot": "old"})
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-OLD")
        self.assertEqual(self.ledger.read_bytes(), second)
        self.assertEqual(self.ledger.stat().st_mtime_ns, before)
        self.assertEqual(self.read_ledger(), b"synthetic generation six written after upgrade")

    def test_crash_before_publication_recovers_old(self):
        self.assertEqual(self.child("upgrade", "new", "before").returncode, 91)
        with self.assertRaisesRegex(RuntimeError, "pending transition"):
            lab.launch(self.root)
        with self.assertRaisesRegex(RuntimeError, "pending transition"):
            lab.switch(self.root, "upgrade", "new")
        self.assertEqual(lab.recover(self.root), "aborted")
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-OLD")

    def test_crash_after_publication_recovers_new(self):
        self.assertEqual(self.child("upgrade", "new", "after").returncode, 92)
        with self.assertRaisesRegex(RuntimeError, "pending transition"):
            lab.launch(self.root)
        self.assertEqual(lab.recover(self.root), "committed")
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-NEW")
        self.assertEqual(lab.recover(self.root), "clean")

    def test_crash_during_staging_refuses_automatic_recovery(self):
        self.assertEqual(self.child("upgrade", "new", "during").returncode, 93)
        intent = (self.root / "intent.json").read_bytes()
        pending = (self.root / "head.json.pending").read_bytes()
        for operation in (lab.launch, lab.recover):
            with self.assertRaisesRegex(RuntimeError, "indeterminate"):
                operation(self.root)
        self.assertEqual((self.root / "intent.json").read_bytes(), intent)
        self.assertEqual((self.root / "head.json.pending").read_bytes(), pending)
        self.assertEqual(lab.read_head(self.root)["slot"], "old")

    def test_changed_code_and_falsified_manifest_refused(self):
        base = self.root / "apps" / "new"
        (base / "probe.py").write_bytes(b"# synthetic alteration\n")
        raw = fixture_pin_ref.wire({"rank": 8, "schema": 3, "probe.py": lab.digest(
            (base / "probe.py").read_bytes())})
        (base / "manifest.json").write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "unverified slot"):
            lab.switch(self.root, "upgrade", "new")
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-OLD")

    def test_rogue_extra_file_denied(self):
        (self.root / "apps" / "new" / "untracked.txt").write_bytes(b"synthetic")
        with self.assertRaisesRegex(ValueError, "unexpected slot files"):
            lab.switch(self.root, "upgrade", "new")

    def test_wrong_direction_no_switch(self):
        with self.assertRaisesRegex(ValueError, "invalid version direction"):
            lab.switch(self.root, "rollback", "new")
        self.assertEqual(lab.read_head(self.root)["epoch"], 10)

    def test_cross_process_contention_fails_closed(self):
        with lab.lock(self.root):
            result = self.child("upgrade", "new", "none")
            self.assertEqual(result.returncode, 95)
            self.assertFalse((self.root / "intent.json").exists())
        self.assertEqual(lab.launch(self.root), "QRYPTPATH-R8-OLD")

    def test_stale_receipt_refuses_recovery(self):
        self.assertEqual(self.child("upgrade", "new", "before").returncode, 91)
        (self.root / "head.json").write_bytes(lab.wire({"epoch": 12, "slot": "old"}))
        with self.assertRaisesRegex(RuntimeError, "indeterminate"):
            lab.recover(self.root)
        self.assertTrue((self.root / "intent.json").exists())


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "child":
        try:
            lab.switch(Path(sys.argv[2]), *sys.argv[3:])
        except RuntimeError as ex:
            if str(ex) == "application gate busy":
                sys.exit(95)
            raise
        sys.exit(0)
    unittest.main(verbosity=2)
