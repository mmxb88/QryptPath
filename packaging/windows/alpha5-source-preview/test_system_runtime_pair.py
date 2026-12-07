"""Inert exact-layout policy controls."""
import unittest
from system_runtime_pair import select,COMMON,CLIENT_ONLY,ROLES

def plan():
    return {'packages':{r:{n:{'bytes':1,'sha256':'a'*64} for n in
        COMMON|({CLIENT_ONLY} if r==ROLES[0] else set())|{r+'.exe','_internal/python314.dll'}} for r in ROLES}}

class Tests(unittest.TestCase):
    def test_exact_selection(self):
        keep,omit=select(plan())
        self.assertEqual(sum(map(len,omit.values())),89)
        self.assertEqual(sum(map(len,keep.values())),4)
    def test_extra_runtime_refused(self):
        p=plan();p['packages'][ROLES[0]]['_internal/VCRUNTIME140_1.dll']={}
        with self.assertRaises(ValueError):select(p)
    def test_missing_runtime_refused(self):
        p=plan();p['packages'][ROLES[1]].pop(next(iter(COMMON)))
        with self.assertRaises(ValueError):select(p)
    def test_original_untouched(self):
        p=plan();n=sum(map(len,p['packages'].values()));select(p)
        self.assertEqual(sum(map(len,p['packages'].values())),n)
if __name__=='__main__':unittest.main(verbosity=2)
