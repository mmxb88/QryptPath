import json
import sqlite3
from contextlib import closing
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from qryptpath.msp_workspace import Workspace

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()

def inventory(tenant='demo-only'):
    d=json.loads(RAW)
    d['tenant']=tenant
    return d

def encode(d): return json.dumps(d).encode()

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)/'msp.sqlite'
        self.w=Workspace.create(self.path)

    def save(self,tenant='demo-only',revision=0,doc=None,horizon=(60,180)):
        return self.w.save(tenant,encode(inventory(tenant) if doc is None else doc),'json',horizon,revision)

    def test_persistence(self):
        self.assertEqual(self.save(),1)
        r=Workspace(self.path).read('demo-only',1)
        self.assertEqual(r['report']['inventory_size'],5)
        self.assertEqual(r['revision'],1)

    def test_clients_separate(self):
        self.save('a')
        self.save('b')
        self.assertEqual(self.w.clients(),[{'tenant':'a','revision':1},{'tenant':'b','revision':1}])
        self.save('a',1)
        self.assertEqual(len(self.w.history('a')),2)
        self.assertEqual(len(self.w.history('b')),1)
        with self.assertRaises(ValueError): self.w.read('b',2)

    def test_mismatch(self):
        with self.assertRaises(ValueError): self.save('a',doc=inventory('b'))
        self.assertEqual(self.w.clients(),[])

    def test_cas(self):
        self.save()
        with self.assertRaises(ValueError): self.save()
        self.assertEqual(len(self.w.history('demo-only')),1)

    def test_concurrent_save(self):
        self.save()
        def run(_):
            try: return self.save(revision=1)
            except ValueError: return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            result=list(pool.map(run,range(8)))
        self.assertEqual(result.count(2),1)
        self.assertEqual(result.count(None),7)

    def test_comparison(self):
        d=inventory()
        self.save(doc=d)
        for row in d['assets']:
            if row['id']=='ca': row['algorithm']='ML-DSA-65'
        d['assets']=[row for row in d['assets'] if row['id']!='storage']
        self.save(revision=1,doc=d)
        r=self.w.compare('demo-only',1,2)
        self.assertEqual(r['removed'],['storage'])
        self.assertEqual(r['changed'][0]['id'],'ca')
        self.assertEqual(r['count_delta']['quantum-vulnerable'],-1)
        self.assertFalse(r['evidence_verified'])
        self.assertFalse(r['migration_authorized'])

    def test_horizon_mismatch(self):
        self.save()
        self.save(revision=1,horizon=(70,180))
        with self.assertRaises(ValueError): self.w.compare('demo-only',1,2)

    def test_bad_order(self):
        self.save()
        for a,b in [(1,1),(2,1),(True,2)]:
            with self.assertRaises(ValueError): self.w.compare('demo-only',a,b)

    def test_no_overwrite_or_recreate(self):
        with self.assertRaises(FileExistsError): Workspace.create(self.path)
        self.path.unlink()
        with self.assertRaises(ValueError): self.w.clients()
        self.assertFalse(self.path.exists())

    def test_integrity_mismatch(self):
        self.save()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE snapshots SET raw=?",(b'{}',))
        with self.assertRaises(ValueError): self.w.read('demo-only',1)

    def test_invalid_does_not_save(self):
        with self.assertRaises(ValueError): self.w.save('a',b'{}','json',[60,180],0)
        self.assertEqual(self.w.clients(),[])

    def test_csv(self):
        raw=(ROOT/'examples/msp-pilot.csv').read_bytes()
        self.assertEqual(self.w.save('a',raw,'csv',[60,180],0),1)
        self.assertEqual(self.w.read('a',1)['report']['analysis']['tenant'],'a')

if __name__=='__main__': unittest.main()
