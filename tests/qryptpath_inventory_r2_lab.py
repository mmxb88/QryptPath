from contextlib import closing
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from qryptpath.offline_inventory_scope import compare_scoped, scoped_bundle, windows_store_scope
from qryptpath.offline_inventory_ledger import publish


def cert(serial):
    key=Ed25519PrivateKey.generate()
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"temporary lab certificate")])
    now=datetime.now(timezone.utc)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(serial)
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key,None).public_bytes(serialization.Encoding.PEM))


class InventoryR2Test(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.folder=Path(t.name)
        self.one,self.two=cert(1),cert(2)
        self.key=b"s"*32
        self.ledger_key=b"k"*32

    def scan(self, data, label="inventory.pem"):
        p=self.folder/label
        p.write_bytes(data)
        return scoped_bundle(p,key=self.key,authorized=True)

    def test_incompatible_paths_and_configuration(self):
        a=self.scan(self.one)
        b=self.scan(self.one,"other.pem")
        self.assertEqual(len(a["scope_id"]),64)
        with self.assertRaises(ValueError):compare_scoped(a,b)

    @unittest.skipUnless(sys.platform=="win32", "Native Windows only")
    def test_native_windows_store_scope(self):
        def bind(stores,digest):
            return windows_store_scope(stores,key=self.key,provider_sha256=digest,authorized=True)
        both=["LocalMachine/Root","CurrentUser/CA"]
        self.assertEqual(bind(both,"a"*64),bind(list(reversed(both)),"a"*64))
        self.assertNotEqual(bind(both,"a"*64),bind(both,"b"*64))
        self.assertNotEqual(bind(both,"a"*64),bind(both[:1],"a"*64))

    def test_lab_add_remove_incomplete_and_restart(self):
        db=self.folder/"history.db"
        def add(s):return publish(db,s,key=self.ledger_key,authorized=True)
        s=self.scan(self.one)
        self.assertEqual(add(s)["generation"],1)
        signature=self.scan(self.one+self.two)
        self.assertEqual(add(signature)["added"],1)
        original=x509.load_der_x509_certificate
        bad=serialization.Encoding.DER
        rejected=x509.load_pem_x509_certificate(self.one).public_bytes(bad)
        def reject(der):
            if der==rejected:raise ValueError("fixture parser refused")
            return original(der)
        with mock.patch.object(x509,"load_der_x509_certificate",side_effect=reject):
            uncertain=self.scan(self.one)
        out=add(uncertain)
        self.assertEqual(out["generation"],2)
        self.assertIsNone(out["not_reobserved"])
        out=add(self.scan(self.two))
        self.assertEqual((out["generation"],out["added"],out["not_reobserved"]),(3,0,1))
        self.assertFalse(out["deletion_verified"])
        with closing(sqlite3.connect(db)) as con:
            self.assertEqual(con.execute("SELECT state,generation FROM history ORDER BY id").fetchall(),
                             [("complete",1),("complete",2),("incomplete",2),("complete",3)])

    def test_abrupt_exit_does_not_publish_inflight_generation(self):
        db=self.folder/"history.db"
        s=self.scan(self.one)
        self.assertEqual(publish(db,s,key=self.ledger_key,authorized=True)["generation"],1)
        p=subprocess.run([sys.executable,"-B","-c",
          "import os,sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute('BEGIN IMMEDIATE');c.execute('UPDATE head SET generation=42');os._exit(33)",
          str(db)],timeout=10)
        self.assertEqual(p.returncode,33)
        self.assertEqual(publish(db,s,key=self.ledger_key,authorized=True)["generation"],2)

    def test_wrong_key_preserves_complete_head(self):
        db=self.folder/"history.db"
        s=self.scan(self.one)
        from cryptography.exceptions import InvalidTag
        publish(db,s,key=self.ledger_key,authorized=True)
        with self.assertRaises(InvalidTag):publish(db,s,key=b"z"*32,authorized=True)
        self.assertEqual(publish(db,s,key=self.ledger_key,authorized=True)["generation"],2)


if __name__=="__main__":
    unittest.main()
