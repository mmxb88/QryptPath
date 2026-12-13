"""Native verification of complete observation/provenance recovery, not just counters."""
import hashlib
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.windows_recovery_ux05 import backup, restore


@unittest.skipUnless(os.name == "nt", "disposable native Windows integration")
class UX05CompleteEvidence(unittest.TestCase):
    def test_current_data_and_restored_evidence_are_distinct(self):
        from test_windows_quality_index05 import set_runner_private_token_owner

        set_runner_private_token_owner()
        tenant="recovery-fixture"
        grant=Grant(tenant,"admin","one")
        def key():
            return wrap_dpapi(secrets.token_bytes(32),tenant,authorized=True)
        with tempfile.TemporaryDirectory() as d:
            p=create_windows_private_root(Path(d)/"Private",authorized=True)
            mainkey,bakkey,restorekey = key(),key(),key()
            payload=encode(dict(schema="qryptpath-public-certificates-1",total=25,rows=[
                dict(sha256=f"{i:064x}",public_key_oid="1.2.840.113549.1.1.1",
                     signature_oid="1.2.840.113549.1.1.11") for i in range(1,26)]))
            digest=hashlib.sha256(payload).hexdigest()
            def open_db(name, wrapped, create=False):
                return WindowsEncryptedQualityIndex(p/name,tenant,wrapped_key=wrapped,
                                                   create=create,authorized=True)
            def totals(db):
                return [db.execute("SELECT COUNT(*) FROM "+t).fetchone()[0]
                        for t in ("observation","source","provenance")]
            with open_db("active.qpi",mainkey,True) as index:
                index.add_source("fixture","host",payload,tenant=tenant,authorized=True)
                adapter=WindowsRevocableReview(index,lambda:grant)
                expected=totals(index.db)
                self.assertEqual(expected,[25,1,25])
                backup(adapter,grant,"backup.qpi",wrapped_key=bakkey,consent=True)
                later=encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
                    dict(sha256="a"*64,public_key_oid="1.2.840.113549.1.1.1",
                         signature_oid="1.2.840.113549.1.1.11")]))
                index.add_source("fixture","host",later,tenant=tenant,authorized=True)
                restore(adapter,grant,"backup.qpi","recovered.qpi",source_wrapped_key=bakkey,
                        wrapped_key=restorekey,consent=True)
                self.assertEqual(totals(index.db),[26,2,26])
                with open_db("recovered.qpi",restorekey) as recovered:
                    self.assertTrue(recovered.verify_integrity())
                    self.assertEqual(totals(recovered.db),expected)
                    self.assertEqual(recovered.source_bytes(digest,authorized=True),payload)
                self.assertNotIn(b"SQLite format 3",(p/"recovered.qpi").read_bytes()[:16])
                self.assertFalse(list(p.glob("ux05-*")))
                # Deliberately damage a disposable encrypted backup page; do
                # not touch the restored or active files.
                with (p/"backup.qpi").open("r+b") as stream:
                    stream.seek(216)
                    byte=stream.read(1)
                    self.assertEqual(len(byte),1)
                    stream.seek(216)
                    stream.write(bytes([byte[0]^1]))
                with self.assertRaises(ValueError):
                    restore(adapter,grant,"backup.qpi","corrupt-restore.qpi",
                            source_wrapped_key=bakkey,wrapped_key=key(),consent=True)
                self.assertFalse((p/"corrupt-restore.qpi").exists())
                self.assertEqual(totals(index.db),[26,2,26])
                print("UX05_FULL recovered_observations=25 provenance_links=25 exact_source_bytes=ok "
                      "active_observations=26 key_distinct=true corrupted_backup=refused",flush=True)
