"""Native NTFS, SQLCipher and DPAPI recovery tests; synthetic inventory records."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.scan_history_ux04 import _ALL, SCHEMA
from qryptpath.windows_recovery_ux05 import backup, restore


@unittest.skipUnless(os.name == "nt", "requires disposable NTFS/DPAPI/SQLCipher Windows environment")
class RecoveryUX05(unittest.TestCase):
    def setUp(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()
        self.tenant = "fixture-ux05"
        self.grant = Grant(self.tenant, "admin", "native-test-epoch")
        self.current = self.grant
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = create_windows_private_root(Path(self.temp.name) / "Private", authorized=True)
        self.old_key, self.backup_key, self.restored_key = (self.key() for _ in range(3))
        self.index = self.open_db("active.qpi", self.old_key, create=True)
        self.addCleanup(self.index.close)
        self.review = WindowsRevocableReview(self.index, lambda: self.current)
        self.review.initialize_scan_history(self.grant, consent=True)

    def key(self, tenant=None):
        return wrap_dpapi(secrets.token_bytes(32), tenant or self.tenant, authorized=True)

    def open_db(self, name, key, *, create=False):
        return WindowsEncryptedQualityIndex(self.path / name, self.tenant, wrapped_key=key,
                                            create=create, authorized=True)

    def save(self, value):
        coverage = [dict(kind=k, scope=s, status="observed", count=value) for k, s in _ALL]
        return self.review.save_scan_summary(self.grant, {"schema": SCHEMA, "coverage": coverage},
                                             consent=True)

    def test_roundtrip_history_exact_without_overwriting_current_or_backup(self):
        self.save(3)
        previous = self.save(4)
        self.assertEqual(backup(self.review, self.grant, "backup.qpi", wrapped_key=self.backup_key,
                                consent=True)["history_count"], 2)
        latest = self.save(8)
        with self.assertRaises(FileExistsError):
            backup(self.review, self.grant, "backup.qpi", wrapped_key=self.backup_key, consent=True)
        with self.assertRaises(PermissionError):
            restore(self.review, self.grant, "backup.qpi", "ACTIVE.qpi",
                    source_wrapped_key=self.backup_key, wrapped_key=self.restored_key, consent=True)
        result = restore(self.review, self.grant, "backup.qpi", "restored.qpi",
                         source_wrapped_key=self.backup_key, wrapped_key=self.restored_key, consent=True)
        self.assertFalse(result["index_switched"])
        with self.open_db("restored.qpi", self.restored_key) as index:
            recovered = WindowsRevocableReview(index, lambda: self.grant)
            self.assertEqual(recovered.scan_summary_history(self.grant), previous)
            self.assertTrue(index.verify_integrity())
        self.assertEqual(self.review.scan_summary_history(self.grant), latest)
        for name in ("backup.qpi", "restored.qpi"):
            self.assertNotIn(b"SQLite format 3", (self.path / name).read_bytes()[:16])
        self.assertFalse(list(self.path.glob("ux05-*")))

    def test_no_consent_wrong_tenant_and_wrong_key_refuse_without_destination(self):
        with self.assertRaises(PermissionError):
            backup(self.review, self.grant, "backup.qpi", wrapped_key=self.backup_key)
        with self.assertRaises(ValueError):
            backup(self.review, self.grant, "backup.qpi", wrapped_key=self.key("other"),
                   consent=True)
        self.assertFalse((self.path / "backup.qpi").exists())
        backup(self.review, self.grant, "backup.qpi", wrapped_key=self.backup_key, consent=True)
        with self.assertRaises(ValueError):
            restore(self.review, self.grant, "backup.qpi", "restored.qpi",
                    source_wrapped_key=self.key(), wrapped_key=self.restored_key, consent=True)
        self.assertFalse((self.path / "restored.qpi").exists())
        self.assertFalse(list(self.path.glob("ux05-*")))

    def test_publication_collision_and_interruption_do_not_replace(self):
        real_rename = os.rename

        def race(src, target):
            target.write_bytes(b"collision marker")
            return real_rename(src, target)

        with patch("qryptpath.windows_recovery_ux05.os.rename", side_effect=race):
            with self.assertRaises(FileExistsError):
                backup(self.review, self.grant, "race.qpi", wrapped_key=self.backup_key, consent=True)
        self.assertEqual((self.path / "race.qpi").read_bytes(), b"collision marker")
        with patch("qryptpath.windows_recovery_ux05.os.rename", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                backup(self.review, self.grant, "interrupted.qpi", wrapped_key=self.backup_key,
                       consent=True)
        self.assertFalse((self.path / "interrupted.qpi").exists())
        self.assertFalse(list(self.path.glob("ux05-*")))

    def test_revoked_or_reviewer_cannot_publish(self):
        self.current = reviewer = Grant(self.tenant, "reviewer", "reviewer-role")
        readonly = WindowsRevocableReview(self.index, lambda: self.current)
        with self.assertRaises(PermissionError):
            backup(readonly, reviewer, "backup.qpi", wrapped_key=self.backup_key, consent=True)
        with self.assertRaises(PermissionError):
            backup(self.review, self.grant, "backup.qpi", wrapped_key=self.backup_key, consent=True)
        self.assertFalse((self.path / "backup.qpi").exists())
