import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from qryptpath.report import render_report


def fixture():
    def asset(i, role, alg, duration, deps):
        return dict(id=i, role=role, algorithm=alg, duration_months=duration,
                    confidentiality_months=120, criticality=5, depends_on=deps,
                    evidence='demo-' + i)
    return dict(tenant='demo-only', assets=[asset('ca','signature','RSA',8,[]),
        asset('gateway','key-establishment','ECDH',4,['ca']),
        asset('lab','key-establishment','ML-KEM-768',0,[]),
        asset('storage','symmetric','AES-256',0,[]),
        asset('legacy','unknown','unknown',6,['gateway'])])


class ReportTests(unittest.TestCase):
    def test_counts_and_bounds(self):
        r = render_report(fixture(), [60,180])
        self.assertIn('<strong>2</strong><span>Quantum-vulnerable',r)
        self.assertIn('Dependency-only lower bound: 18 months',r)
        self.assertIn('Total assets: 5',r)
        self.assertIn('PQC reported (unverified)',r)
        self.assertIn('-48 — 72',r)
        self.assertIn('demo-gateway',r)
        self.assertIn('Resources, budgets and rollback are not evaluated',r)

    def test_deterministic_no_mutation(self):
        d = fixture(); before = copy.deepcopy(d)
        r = render_report(d,[60,180]); self.assertEqual(d,before)
        d['assets'].reverse(); self.assertEqual(r,render_report(d,[60,180]))

    def test_empty(self):
        r = render_report(dict(tenant='demo',assets=[]),[1,2])
        self.assertIn('Total assets: 0',r)
        self.assertIn('lower bound: 0 months',r)

    def test_reject_invalid(self):
        d = fixture(); d['assets'][0]['depends_on'] = ['gateway']
        with self.assertRaises(ValueError): render_report(d,[60,180])
        with self.assertRaises(ValueError): render_report(fixture(),[180,60])
        d = fixture(); d['tenant'] = '<script>alert(1)</script>'
        with self.assertRaises(ValueError): render_report(d,[60,180])

    def test_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp)/'inventory.json'; p.write_text(json.dumps(fixture()))
            def run():
                return subprocess.run([sys.executable,'-m','qryptpath.report',str(p),
                    '--horizon','60','180'],capture_output=True,timeout=10)
            before = p.read_bytes(); r = run()
            self.assertEqual(r.returncode,0); self.assertEqual(p.read_bytes(),before)
            self.assertTrue(r.stdout.startswith(b'<!doctype html>'))
            self.assertIn(b"default-src 'none'",r.stdout)
            for invalid in (b'{"tenant":"a","tenant":"b","assets":[]}',b' '*4000001):
                p.write_bytes(invalid); r=run(); self.assertEqual(r.returncode,2)
                self.assertEqual(r.stdout,b''); self.assertIn(b'Input rejected',r.stderr)

    def test_scale_10000(self):
        a = fixture()['assets'][0]
        d = dict(tenant='synthetic',assets=[dict(a,id=f'a{i:05}') for i in range(10000)])
        r = render_report(d,[60,180]); self.assertIn('Total assets: 10000',r)
        self.assertEqual(r.count('<tr>'),10001)
