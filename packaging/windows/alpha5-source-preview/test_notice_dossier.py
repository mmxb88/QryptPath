"""Dossier reconciliation controls; no redistribution approval."""
import unittest
from copy import deepcopy
from notice_dossier import reconcile,ROLES

def fixture():
    r={role:{} for role in ROLES}
    o={role:{} for role in ROLES}
    native=[]
    for i,role in enumerate(ROLES):
        n=role+'.exe';rec=dict(bytes=5,sha256=str(i)*64)
        r[role][n]=rec
        native.append(dict(role=role,path=n,**rec,origin_status='unmapped-review-required',wheel_byte_matches=[],python_runtime_byte_matches=[]))
        n='_internal/ucrtbase.dll';rec=dict(bytes=4,sha256='a'*64)
        o[role][n]=rec
        native.append(dict(role=role,path=n,**rec,origin_status='unmapped-review-required',wheel_byte_matches=[],python_runtime_byte_matches=[]))
    return dict(original_pair_sha256='b'*64,retained=r,omitted=o),dict(pair_manifest_sha256='b'*64,native=native)

class Tests(unittest.TestCase):
    def test_retained_subset(self):
        p,r=fixture();rows=reconcile(p,r)
        self.assertEqual(len(rows),2)
        self.assertTrue(all(x['license_status']=='review-required' for x in rows))
    def test_cross_build_refused(self):
        p,r=fixture();r['pair_manifest_sha256']='c'*64
        with self.assertRaises(ValueError):reconcile(p,r)
    def test_mismatched_native_digest(self):
        p,r=fixture();r['native'][0]['sha256']='f'*64
        with self.assertRaises(ValueError):reconcile(p,r)
    def test_duplicate_native_refused(self):
        p,r=fixture();r['native'].append(deepcopy(r['native'][0]))
        with self.assertRaises(ValueError):reconcile(p,r)
    def test_missing_omitted_native_refused(self):
        p,r=fixture();r['native'].pop()
        with self.assertRaises(ValueError):reconcile(p,r)
if __name__=='__main__':unittest.main(verbosity=2)
