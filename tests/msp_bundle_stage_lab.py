"""Offline bundle staging tests with deterministic synthetic ZIP fixtures."""
import hashlib,importlib.util,json,tempfile,unittest,zipfile
from pathlib import Path

source=Path(__file__).resolve().parents[1]/'packaging/windows/verify_stage_msp_bundle.py'
spec=importlib.util.spec_from_file_location('stage_bundle',source)
mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)

class BundleTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name).resolve()
        self.files={'MSP-LAB-DEPLOYMENT.md':b'guide','QryptPath-LabService.psm1':b'module'}
        for role in mod.ROLES:
            for suffix in ('QryptPath-MSP-'+role.title()+'.exe','LICENSE','_internal/runtime.dll','runtime-notices/notice.txt'):
                self.files[role+'/'+suffix]=b'synthetic'
        self.m=dict(schema=2,synthetic_only=True,signed=False,
                    sources={'client_server':'a'*40,'admin':'b'*40},
                    qualification_runs={'client_server':'1','admin':'2'},
                    artifacts={r:'a'*64 for r in mod.ROLES},
                    files=[dict(path=k,size=len(v),sha256=mod.digest(v)) for k,v in self.files.items()])
    def archive(self,extra=(),manifest=None):
        p=self.root/'bundle.zip'
        with zipfile.ZipFile(p,'w') as z:
            for k,v in self.files.items():z.writestr(k,v)
            z.writestr('MANIFEST.json',json.dumps(self.m if manifest is None else manifest))
            for k,v in extra:z.writestr(k,v)
        return p,mod.digest(p.read_bytes())
    def test_verify_and_stage(self):
        p,sha=self.archive();files,m=mod.verified_bundle(p,sha)
        dest=self.root/'staged'
        self.assertEqual(mod.stage(files,dest,confirmed=True),len(self.files)+1)
        self.assertEqual({str(x.relative_to(dest)).replace('\\','/'):x.read_bytes() for x in dest.rglob('*') if x.is_file()},files)
    def test_outer_digest(self):
        p,sha=self.archive()
        with self.assertRaises(ValueError):mod.verified_bundle(p,'0'*64)
    def test_payload_digest(self):
        self.files['client/LICENSE']=b'changed'
        with self.assertRaises(ValueError):mod.verified_bundle(*self.archive())
    def test_unsafe_paths(self):
        for name in ('../evil','client/_internal/../evil','client/_internal/CON.txt','client/_internal/evil:stream','client/_internal/evil.','client/_internal/evil.key'):
            with self.subTest(name=name),self.assertRaises(ValueError):mod.verified_bundle(*self.archive([(name,b'x')]))
    def test_duplicate_case(self):
        with self.assertRaises(ValueError):mod.verified_bundle(*self.archive([('client/_internal/Runtime.dll',b'x')]))
    def test_no_overwrite_or_unconfirmed(self):
        files,m=mod.verified_bundle(*self.archive())
        dest=self.root/'existing';dest.mkdir();(dest/'sentinel').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):mod.stage(files,dest,confirmed=True)
        with self.assertRaises(ValueError):mod.stage(files,self.root/'new')
        self.assertEqual((dest/'sentinel').read_bytes(),b'keep')
        self.assertFalse((self.root/'new').exists())
    def test_missing_manifest_entry(self):
        self.m['files'].pop()
        with self.assertRaises(ValueError):mod.verified_bundle(*self.archive())

if __name__=='__main__':unittest.main()
