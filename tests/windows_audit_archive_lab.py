"""Native SQLCipher archive qualification, no source deletion or production data."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from qryptpath.msp_audit_archive import Archive,create_archive,ROWS
from qryptpath.msp_service_audit import AuditJournal
from windows_audit_scan_benchmark_lab import fixture

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.src=self.root/'audit.db'
        self.dst=self.root/'archive.db'
        self.sk=os.urandom(32)
        self.ak=os.urandom(32)
        self.j=AuditJournal.create(self.src,self.sk)
        fixture(self.j,100)

    def create(self):
        return create_archive(self.src,self.dst,self.sk,self.ak,authorized=True)

    def anchor(self):
        with self.j.connection() as db:
            n,h=db.execute('SELECT seq,mac FROM head').fetchone()
        return dict(expected_count=n,expected_head=h.hex())

    def verify(self,anchor=None):
        return Archive(self.dst,self.sk,self.ak).verify(**(anchor or self.anchor()))

    def test_full_capacity_preserve_exact_rows(self):
        p=self.root/'full.db'
        self.j=AuditJournal.create(p,self.sk)
        self.src=p
        fixture(self.j,100000)
        before=hashlib.sha256(p.read_bytes()).digest()
        anchor=self.anchor()
        result=self.create()
        self.assertEqual(result,self.verify(anchor))
        self.assertEqual(result['events'],100000)
        self.assertFalse(result['external_freshness_verified'])
        with self.j.connection() as old, Archive(self.dst,self.sk,self.ak).connection() as new:
            self.assertEqual(old.execute(ROWS).fetchall(),new.execute(ROWS).fetchall())
        self.assertEqual(hashlib.sha256(p.read_bytes()).digest(),before)
        print('AUDIT_ARCHIVE_FULL_OK events=100000 source_unchanged=true exact_rows=true',flush=True)

    def test_independent_anchor_after_source_advances(self):
        a=self.anchor()
        self.create()
        self.j.append('f'*32,'clients','intent')
        self.j.append('f'*32,'clients','success')
        self.assertEqual(self.verify(a)['events'],100)
        with self.assertRaisesRegex(ValueError,'anchor mismatch'):self.verify()

    def test_keys_and_plaintext_refused(self):
        self.create()
        a=self.anchor()
        for sk,ak in ((os.urandom(32),self.ak),(self.sk,os.urandom(32)),(self.sk,self.sk)):
            with self.assertRaises(ValueError):Archive(self.dst,sk,ak).verify(**a)
        with closing(sqlite3.connect(self.dst.as_uri()+'?mode=ro',uri=True)) as plain:
            with self.assertRaises(sqlite3.DatabaseError):plain.execute('SELECT * FROM audit').fetchall()
        self.assertNotEqual(self.dst.read_bytes()[:16],b'SQLite format 3\0')

    def test_manifest_tampering(self):
        self.create()
        with Archive(self.dst,self.sk,self.ak).connection() as db:
            db.execute('UPDATE archive_manifest SET mac=?',(b'\0'*32,))
        with self.assertRaisesRegex(ValueError,'manifest refused'):self.verify()

    def test_history_tampering(self):
        self.create()
        with Archive(self.dst,self.sk,self.ak).connection() as db:
            db.execute("UPDATE audit SET state='operation-refused' WHERE seq=2")
        with self.assertRaisesRegex(ValueError,'history refused'):self.verify()

    def test_unresolved_source_refused(self):
        self.j.append('f'*32,'save','intent')
        before=self.src.read_bytes()
        with self.assertRaisesRegex(ValueError,'resolved authenticated source required'):self.create()
        self.assertFalse(self.dst.exists())
        self.assertEqual(self.src.read_bytes(),before)

    def test_existing_destination_and_authorization(self):
        with self.assertRaises(PermissionError):create_archive(self.src,self.dst,self.sk,self.ak)
        self.dst.write_bytes(b'existing')
        with self.assertRaisesRegex(ValueError,'new archive destination'):self.create()
        self.assertEqual(self.dst.read_bytes(),b'existing')

    def test_hardlink_refused(self):
        alias=self.root/'alias.db'
        os.link(self.src,alias)
        with self.assertRaisesRegex(ValueError,'single-link'):self.create()
        self.assertFalse(self.dst.exists())

    def test_incomplete_archive_refused(self):
        self.dst.touch()
        with self.assertRaises(ValueError):self.verify()
        self.assertTrue(self.dst.exists())

if __name__=='__main__':
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise SystemExit('hosted Windows only')
    unittest.main(verbosity=2)
