import unittest
from concurrent.futures import ThreadPoolExecutor
from qryptpath.msp_portfolio import Portfolio


def document(tenant, algorithm='RSA'):
    return dict(tenant=tenant, assets=[dict(id='same-id', role='signature', algorithm=algorithm,
                duration_months=1, confidentiality_months=None, criticality=5,
                depends_on=[], evidence='unverified')])


class PortfolioTests(unittest.TestCase):
    def setUp(self):
        self.p = Portfolio([('alice','a','editor'), ('bob','b','editor'), ('viewer','a','viewer'),
                            ('msp','a','viewer'), ('msp','b','viewer')])
        self.p.put('alice','a',document('a'),0)
        self.p.put('bob','b',document('b','ML-DSA-65'),0)

    def test_isolation(self):
        self.assertEqual(self.p.tenants('alice'),['a'])
        self.assertEqual(self.p.tenants('msp'),['a','b'])
        self.assertEqual(self.p.tenants('unknown'),[])
        for tenant in ('b','missing'):
            for action in (lambda: self.p.read('alice',tenant), lambda: self.p.assess('alice',tenant,[60,120]),
                           lambda: self.p.put('alice',tenant,document(tenant),0)):
                with self.assertRaisesRegex(PermissionError,'access denied'): action()

    def test_roles(self):
        self.assertEqual(self.p.read('viewer','a')['revision'],1)
        with self.assertRaises(PermissionError): self.p.put('viewer','a',document('a'),1)
        with self.assertRaises(PermissionError): self.p.read('viewer','b')

    def test_scope_and_revisions(self):
        for doc, rev in ((document('b'),1),(document('a'),0),(document('a'),True)):
            with self.assertRaises(ValueError): self.p.put('alice','a',doc,rev)
        bad = document('a'); bad['assets'][0]['depends_on']=['missing']
        with self.assertRaises(ValueError): self.p.put('alice','a',bad,1)
        self.assertEqual(self.p.read('alice','a')['revision'],1)

    def test_copies_and_assessment(self):
        doc=document('a'); self.p.put('alice','a',doc,1); doc['assets'].clear()
        row=self.p.read('alice','a'); row['document']['assets'].clear()
        a=self.p.assess('msp','a',[60,120]); b=self.p.assess('msp','b',[60,120])
        self.assertEqual(a['analysis']['assets'][0]['classification'],'quantum-vulnerable')
        self.assertEqual(b['analysis']['assets'][0]['classification'],'pqc-algorithm-reported')
        self.assertFalse(b['migration_ready']); self.assertFalse(b['production_evidence_verified'])

    def test_conflicting_writers(self):
        def attempt(_):
            try: return self.p.put('alice','a',document('a'),1)
            except ValueError: return 'conflict'
        with ThreadPoolExecutor(max_workers=8) as pool: results=list(pool.map(attempt,range(32)))
        self.assertEqual(results.count(2),1); self.assertEqual(results.count('conflict'),31)
        self.assertEqual(self.p.read('bob','b')['revision'],1)

    def test_grants(self):
        for grants in ([('a','b','admin')],[('a','b','editor'),('a','b','viewer')]):
            with self.assertRaises(ValueError): Portfolio(grants)
        grants=[('a','b','viewer')]; p=Portfolio(grants); grants.append(('a','c','editor'))
        self.assertEqual(p.tenants('a'),['b'])
        with self.assertRaises(ValueError): p.assess('a','b',[60,120])
