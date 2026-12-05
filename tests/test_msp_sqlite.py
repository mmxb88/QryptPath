import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_sqlite import SQLitePortfolio
from test_msp_portfolio import document


class SQLitePortfolioTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)/'portfolio.db'
        self.p = SQLitePortfolio.initialize(self.path,[('alice','a','editor'),('bob','b','editor'),('reader','a','viewer')])
        self.p.put('alice','a',document('a'),0)
        self.p.put('bob','b',document('b','ML-DSA-65'),0)

    def test_restart_history(self):
        self.p.put('alice','a',document('a','ML-DSA-65'),1)
        p = SQLitePortfolio(self.path)
        self.assertEqual(p.read('reader','a')['revision'],2)
        self.assertEqual(p.assess('reader','a',[60,120],1)['analysis']['assets'][0]['classification'],'quantum-vulnerable')
        self.assertEqual(p.assess('reader','a',[60,120])['analysis']['assets'][0]['classification'],'pqc-algorithm-reported')
        self.assertFalse(p.assess('reader','a',[60,120])['migration_ready'])

    def test_isolation(self):
        p = SQLitePortfolio(self.path)
        self.assertEqual(p.tenants('alice'),['a'])
        for tenant in ('b','missing'):
            for action in (lambda: p.read('alice',tenant,1),lambda: p.assess('alice',tenant,[60,120]),lambda: p.put('alice',tenant,document(tenant),0)):
                with self.assertRaisesRegex(PermissionError,'access denied'): action()
        with self.assertRaises(PermissionError): p.put('reader','a',document('a'),1)

    def test_concurrent_connections(self):
        def attempt(_):
            try: return SQLitePortfolio(self.path).put('alice','a',document('a'),1)
            except ValueError: return 'conflict'
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(2),1); self.assertEqual(results.count('conflict'),31)
        self.assertEqual(self.p.read('bob','b')['revision'],1)

    def test_failed_write(self):
        for doc,rev in [(document('b'),1),(document('a'),0),(document('a'),True)]:
            with self.assertRaises(ValueError): self.p.put('alice','a',doc,rev)
        d=document('a'); d['assets'][0]['depends_on']=['missing']
        with self.assertRaises(ValueError): self.p.put('alice','a',d,1)
        self.assertEqual(self.p.read('alice','a')['revision'],1)
        with self.assertRaises(ValueError): self.p.read('alice','a',2)

    def test_corruption(self):
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE revisions SET payload='{}' WHERE tenant='a'")
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.p.read('alice','a')
        with self.assertRaisesRegex(ValueError,'integrity mismatch'): self.p.put('alice','a',document('a'),1)
        self.assertEqual(self.p.read('bob','b')['revision'],1)

    def test_provisioning(self):
        with self.assertRaises(FileExistsError): SQLitePortfolio.initialize(self.path,[])
        self.assertEqual(SQLitePortfolio(self.path).tenants('alice'),['a'])
        missing=Path(self.tmp.name)/'missing.db'
        with self.assertRaises(sqlite3.OperationalError): SQLitePortfolio(missing)
        self.assertFalse(missing.exists())
        with self.assertRaises(ValueError): SQLitePortfolio.initialize(missing,[('a','b','admin')])
        self.assertFalse(missing.exists())
