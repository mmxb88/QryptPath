import secrets
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_audit import AuditedPortfolio
from qryptpath.msp_sealed import SealedPortfolio, QUERIES
from qryptpath.msp_sqlite import checksum, encode
from test_msp_portfolio import document


class SealedTests(unittest.TestCase):
    def fixture(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        path=Path(tmp.name)/'sealed.db'; key=secrets.token_bytes(32)
        clock=lambda:10**12
        p,keys,admin=SealedPortfolio.initialize(path,[('a','a','editor'),('b','b','viewer')],key,clock)
        a=p.login(keys['a']); p.put(a,'a',document('a'),0)
        return path,key,clock,p,keys,admin,a

    def test_reopen_and_legacy(self):
        path,key,clock,p,keys,admin,a=self.fixture()
        with self.assertRaises(ValueError): AuditedPortfolio(path,key,clock)
        with self.assertRaises(ValueError): SealedPortfolio(path,secrets.token_bytes(32),clock)
        p=SealedPortfolio(path,key,clock)
        self.assertEqual(p.read(a,'a')['revision'],1)
        self.assertFalse(p.assess(a,'a',[60,120])['migration_ready'])
        new=p.rotate(keys['a']); a=p.login(new); p.revoke(admin,'a')
        with self.assertRaises(PermissionError): p.read(a,'a')

    def test_security_tables(self):
        for sql in ("UPDATE grants SET role='editor' WHERE principal='b'", "DELETE FROM credentials WHERE principal='a'", "UPDATE sessions SET expires=expires+1", "UPDATE state SET highwater=0", "UPDATE state SET admin='fake'", "DELETE FROM state_seal"):
            with self.subTest(sql=sql):
                path,key,clock,p,keys,admin,a=self.fixture()
                with closing(sqlite3.connect(path)) as db:
                    with db: db.execute(sql)
                with self.assertRaisesRegex(ValueError,'state integrity'): p.read(a,'a')

    def test_recomputed_inventory_checksum(self):
        path,key,clock,p,keys,admin,a=self.fixture()
        payload=encode(document('a','ML-DSA-65'))
        with closing(sqlite3.connect(path)) as db:
            with db: db.execute('UPDATE revisions SET payload=?,sha256=?',(payload,checksum('a',1,payload)))
        with self.assertRaisesRegex(ValueError,'state integrity'): p.read(a,'a')

    def test_schema_mutation(self):
        path,key,clock,p,keys,admin,a=self.fixture()
        with closing(sqlite3.connect(path)) as db:
            with db: db.execute('CREATE TABLE unexpected(x)')
        with self.assertRaisesRegex(ValueError,'state integrity'): p.read(a,'a')

    def test_capacity_rolls_back(self):
        path,key,clock,p,keys,admin,a=self.fixture()
        before=p.checkpoint(admin)
        with closing(sqlite3.connect(path)) as db:
            rows=sum(len(db.execute(query).fetchall()) for _,query in QUERIES)
        with patch('qryptpath.msp_sealed.MAX_ROWS',rows+1):
            with self.assertRaisesRegex(ValueError,'capacity'): p.put(a,'a',document('a'),1)
        self.assertEqual(p.checkpoint(admin),before)
        self.assertEqual(p.read(a,'a')['revision'],1)

    def test_denial_preserves_seal(self):
        path,key,clock,p,keys,admin,a=self.fixture()
        with self.assertRaises(PermissionError): p.read(a,'b')
        self.assertEqual(SealedPortfolio(path,key,clock).read(a,'a')['revision'],1)
