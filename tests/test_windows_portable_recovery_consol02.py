"""Native Windows SQLCipher/DPAPI, two private roots on one host, fictitious records."""
from hashlib import sha256
import os
from pathlib import Path
import secrets
import shutil
import tempfile
import unittest
from unittest.mock import patch

from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import unwrap_dpapi, wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.scan_history_ux04 import SCHEMA, _ALL
from qryptpath.windows_portable_recovery_consol02 import export_portable, restore_portable


@unittest.skipUnless(os.name == "nt", "requires native Windows SQLCipher, DPAPI and NTFS")
class PortableRecoveryTests(unittest.TestCase):
    def setUp(self):
        from test_windows_quality_index05 import set_runner_private_token_owner
        set_runner_private_token_owner()
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name)
        self.src_tenant = "portable-fixture-org"
        self.src_root, self.src, self.src_review, self.src_grant, self.src_key = self.origin(
            "PortableSource", self.src_tenant)
        self.dst_root, self.dst, self.dst_review, self.dst_grant, self.dst_key = self.origin(
            "PortableDestination", self.src_tenant)

    def origin(self, folder, tenant):
        loc = create_windows_private_root(self.home/folder,authorized=True)
        key = secrets.token_bytes(32)
        index = WindowsEncryptedQualityIndex(loc/"live.qpi",tenant,
                     wrapped_key=wrap_dpapi(key,tenant,authorized=True),create=True,authorized=True)
        self.addCleanup(index.close)
        grant = Grant(tenant,"admin","session")
        return loc, index, WindowsRevocableReview(index,lambda:grant), grant, key

    def exported(self):
        marker = b"portable_fiction_only"
        raw = encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[dict(
            sha256="a"*64, public_key_oid="1.2.840.113549.1.1.1",
            signature_oid="1.2.840.113549.1.1.11")]))
        self.src.add_source(marker.decode(),"synthetic-machine",raw,
                            tenant=self.src_tenant,authorized=True)
        self.src_review.initialize_scan_history(self.src_grant,consent=True)
        history = {"schema": SCHEMA, "coverage":[
            dict(kind=k,scope=s,status="observed",count=1) for k,s in _ALL]}
        self.src_review.save_scan_summary(self.src_grant,history,consent=True)
        expected = self.src_review.save_scan_summary(self.src_grant,history,consent=True)
        report, key = export_portable(self.src_review,self.src_grant,"transfer.qpi",
                                      consent=True,laboratory=True)
        self.assertEqual(report["history_count"],2)
        self.assertNotEqual(key,self.src_key)
        self.assertNotIn(marker,(self.src_root/"transfer.qpi").read_bytes())
        shutil.copyfile(self.src_root/"transfer.qpi",self.dst_root/"transfer.qpi")
        return key,raw,expected

    def test_fresh_rewrap_restores_exact_source_and_history_without_active_mutation(self):
        key,raw,expected = self.exported()
        report, local = restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","restored.qpi",
                                         recovery_key=key,consent=True,laboratory=True)
        self.assertFalse(report["index_switched"])
        fresh = unwrap_dpapi(local,self.src_tenant,authorized=True)
        self.assertNotEqual(fresh,key)
        self.assertNotEqual(fresh,self.dst_key)
        with WindowsEncryptedQualityIndex(self.dst_root/"restored.qpi",self.src_tenant,
                                          wrapped_key=local,authorized=True) as result:
            review = WindowsRevocableReview(result,lambda:self.dst_grant)
            self.assertEqual(review.scan_summary_history(self.dst_grant),expected)
            self.assertEqual(result.counts()["observation"],1)
            self.assertEqual(result.source_bytes(sha256(raw).hexdigest(),authorized=True),raw)
        transfer_wrapped = wrap_dpapi(key,self.src_tenant,authorized=True)
        with self.assertRaises(ValueError):
            WindowsEncryptedQualityIndex(self.dst_root/"restored.qpi",self.src_tenant,
                                             wrapped_key=transfer_wrapped,authorized=True)
        self.assertEqual(self.dst.counts()["observation"],0)
        self.assertEqual(self.src.counts()["observation"],1)

    def test_lab_gate_wrong_key_sidecar_and_wrong_tenant_deny(self):
        with self.assertRaises(PermissionError):
            export_portable(self.src_review,self.src_grant,"transfer.qpi",consent=True)
        with self.assertRaises(PermissionError):
            export_portable(self.src_review,self.src_grant,"transfer.qpi",laboratory=True)
        self.assertFalse((self.src_root/"transfer.qpi").exists())
        key,_,_ = self.exported()
        with self.assertRaises(ValueError):
            restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","new.qpi",
                             recovery_key=bytes([key[0]^1])+key[1:],consent=True,laboratory=True)
        with patch("qryptpath.windows_portable_recovery_consol02._new_key",return_value=key):
            with self.assertRaises(RuntimeError):
                restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","new.qpi",
                                 recovery_key=key,consent=True,laboratory=True)
        sidecar = self.dst_root/"transfer.qpi-wal"
        sidecar.touch()
        with self.assertRaises(ValueError):
            restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","new.qpi",
                             recovery_key=key,consent=True,laboratory=True)
        sidecar.unlink()
        other_root,_,other_review,other_grant,_ = self.origin("OtherOrg","other-tenant")
        shutil.copyfile(self.src_root/"transfer.qpi",other_root/"transfer.qpi")
        with self.assertRaises(ValueError):
            restore_portable(other_review,other_grant,"transfer.qpi","new.qpi",
                             recovery_key=key,consent=True,laboratory=True)
        self.assertFalse((self.dst_root/"new.qpi").exists())
        self.assertFalse((other_root/"new.qpi").exists())

    def test_no_overwrite_active_or_colliding_target(self):
        key,_,_ = self.exported()
        with self.assertRaises(PermissionError):
            restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","LIVE.qpi",
                             recovery_key=key,consent=True,laboratory=True)
        with self.assertRaises(PermissionError):
            restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","TRANSFER.qpi",
                             recovery_key=key,consent=True,laboratory=True)
        existed = self.dst_root/"occupied.qpi"
        existed.write_bytes(b"fixture original")
        with self.assertRaises(FileExistsError):
            restore_portable(self.dst_review,self.dst_grant,"transfer.qpi","occupied.qpi",
                             recovery_key=key,consent=True,laboratory=True)
        self.assertEqual(existed.read_bytes(),b"fixture original")
        self.assertEqual(self.dst.counts()["observation"],0)
