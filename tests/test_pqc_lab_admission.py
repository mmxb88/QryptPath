import copy
import unittest
from pathlib import Path
from qryptpath.pqc_lab_admission import plan_lab_supported, profile
from qryptpath.scheduler_coupled import digest
from test_scale_policy import fixture
from test_scale_compat import matrix

LOG = (Path(__file__).parent / 'fixtures' / 'r4c-targeted.log').read_bytes()


def setup(n=2,h=3):
    d,p=fixture(n,h); m=matrix(d,p,[])
    req=dict(input_sha256=digest([d,p,m]),records=[dict(task=r['id'],alternative='slow',profile=profile()) for r in d['tasks']])
    return d,p,m,req


def run(args,log=LOG): return plan_lab_supported(*args,log,expected_version='v1')


class LabAdmissionTests(unittest.TestCase):
    def test_filter(self):
        args=setup(); before=copy.deepcopy(args); r=run(args)
        self.assertEqual(r['status'],'optimal'); self.assertEqual(r['matched_approvals'],2)
        self.assertTrue(all(x['alternative']=='slow' for x in r['candidate']['schedule']))
        self.assertFalse(r['migration_ready']); self.assertFalse(r['production_evidence_verified']); self.assertEqual(args,before)

    def test_scope(self):
        for key,value in [('authentication','ML-DSA-65'),('client','OpenSSL-3.5.5'),('server','NSS-3.110'),('transport','production'),('group','X25519'),('protocol','TLS1.2')]:
            args=setup(); args[-1]['records'][0]['profile'][key]=value
            self.assertEqual(run(args)['status'],'lab-evidence-blocked')
        args=setup(); args[-1]['records'].pop()
        self.assertEqual(run(args)['lab_unsupported_tasks'],['1'])

    def test_tamper(self):
        args=setup()
        with self.assertRaises(ValueError): run(args,LOG+b'\n')
        args[-1]['records'].append(args[-1]['records'][0])
        with self.assertRaises(ValueError): run(args)
        args=setup(); args[0]['tenant']='other'
        with self.assertRaises(ValueError): run(args)

    def test_policy_and_matrix(self):
        d,p,m,r=setup(); p['approvals']=[]; m=matrix(d,p,[]); r['input_sha256']=digest([d,p,m])
        self.assertEqual(run((d,p,m,r))['status'],'policy-blocked')
        d,p,m,r=setup(); d['tasks'][1]['depends_on']=['0']; m=matrix(d,p,[]); r['input_sha256']=digest([d,p,m])
        self.assertEqual(run((d,p,m,r))['status'],'compatibility-blocked')

    def test_large(self):
        d,p,m,r=setup(1000,365); d['capacities']['staff']=[10]*365; m=matrix(d,p,[]); r['input_sha256']=digest([d,p,m])
        out=run((d,p,m,r)); self.assertEqual(out['status'],'feasible'); self.assertEqual(out['candidate']['objective'],[200,200,1000]); self.assertEqual(out['matched_approvals'],1000)
