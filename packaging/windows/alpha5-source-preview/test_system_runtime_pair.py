"""Inert exact-layout policy controls."""
import unittest,tempfile
from pathlib import Path
from system_runtime_pair import select,COMMON,CLIENT_ONLY,ROLES,restricted_environment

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
    def test_windows_environment_case_and_restricted_path(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d).absolute();(root/'System32').mkdir()
            for key in ('SYSTEMROOT','SystemRoot','systemroot'):
                source={key:str(root),'Path':'untrusted-path','PythonPath':'untrusted-module','_PYI_HOME':'untrusted-bundle','TEMP':'kept'}
                env=restricted_environment(source)
                self.assertEqual(env['SYSTEMROOT'],str(root))
                self.assertEqual(env['PATH'],str(root/'System32')+';'+str(root))
                self.assertEqual(env['TEMP'],'kept')
                self.assertNotIn('PYTHONPATH',env)
                self.assertNotIn('_PYI_HOME',env)
                self.assertEqual(source['Path'],'untrusted-path')
    def test_missing_invalid_ambiguous_root_refused(self):
        for env in ({},{'SystemRoot':'relative'},{'SYSTEMROOT':'a','SystemRoot':'b'}):
            with self.assertRaises(ValueError):restricted_environment(env)
if __name__=='__main__':unittest.main(verbosity=2)
