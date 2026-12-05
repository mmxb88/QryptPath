import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_backup_crypto import encrypt, decrypt, MAGIC, MAX_BYTES, MAX_CONTEXT


class BackupCryptoTests(unittest.TestCase):
    def setUp(self):
        self.key = secrets.token_bytes(32)
        self.context = b'synthetic-tenant/portfolio/v1'
        self.data = b'confidential synthetic portfolio\x00\xff'
        self.blob = encrypt(self.data, self.key, self.context)

    def test_roundtrip_and_empty(self):
        self.assertEqual(decrypt(self.blob, self.key, self.context), self.data)
        self.assertEqual(decrypt(encrypt(b'', self.key, self.context), self.key, self.context), b'')

    def test_wrong_key(self):
        with self.assertRaises(PermissionError): decrypt(self.blob, secrets.token_bytes(32), self.context)

    def test_wrong_context(self):
        with self.assertRaises(PermissionError): decrypt(self.blob, self.key, b'other-tenant/portfolio/v1')

    def test_tampering(self):
        for offset in (len(MAGIC), len(MAGIC)+12, len(self.blob)-1):
            damaged = bytearray(self.blob); damaged[offset] ^= 1
            with self.assertRaises(PermissionError): decrypt(bytes(damaged), self.key, self.context)

    def test_malformed_envelopes(self):
        for value in (b'', b'wrong'+self.blob[5:], self.blob[:20], self.blob+b'x'*(MAX_BYTES+1)):
            with self.assertRaises(ValueError): decrypt(value, self.key, self.context)

    def test_bounds(self):
        for key, context in ((b'x'*31,self.context),(self.key,b''),(self.key,b'x'*(MAX_CONTEXT+1))):
            with self.assertRaises(ValueError): encrypt(self.data,key,context)
        with self.assertRaises(ValueError): encrypt(b'x'*(MAX_BYTES+1), self.key, self.context)

    def test_nonce_sample(self):
        blobs = [encrypt(self.data, self.key, self.context) for _ in range(256)]
        self.assertEqual(len({b[len(MAGIC):len(MAGIC)+12] for b in blobs}),256)
        self.assertTrue(all(decrypt(b,self.key,self.context)==self.data for b in blobs))

    def test_sqlite_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'synthetic.db'
            with sqlite3.connect(path) as db:
                db.execute('CREATE TABLE synthetic(value BLOB)')
                db.execute('INSERT INTO synthetic VALUES(?)',(self.data,))
            db.close()
            raw = path.read_bytes()
            envelope = encrypt(raw,self.key,self.context)
            self.assertIn(self.data,raw)
            self.assertNotIn(self.data,envelope)
            self.assertEqual(decrypt(envelope,self.key,self.context),raw)
            self.assertEqual(path.read_bytes(),raw)
