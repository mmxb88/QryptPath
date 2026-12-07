"""Actual filesystem controls on inert bytes; no executable or service."""
import tempfile,unittest
from pathlib import Path
from paired_build import canonical,manifest,ROLES
from stage_local_build import inventory,sha,LOCK_SHA
from local_build import SOURCE_SHA
from system_runtime_pair import derive,COMMON,CLIENT_ONLY
from system_runtime_stage import verify,stage_role

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.base=Path(t.name);self.root=self.base/'original';self.root.mkdir()
        for role in ROLES:
            folder=self.root/role;folder.mkdir()
            files=COMMON|({CLIENT_ONLY,'_internal/collectors/msp_windows_certificates_v2.ps1'} if role==ROLES[0] else {'_internal/sqlcipher.pyd'})|{role+'.exe'}
            for name in files:
                path=folder/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(name.encode())
        self.receipt=self.base/'server.json'
        self.receipt.write_bytes(canonical(dict(schema=1,kind='unsigned-local-synthetic-build',source_sha256=SOURCE_SHA,wheel_lock_sha256=LOCK_SHA,files=inventory(self.root/ROLES[1]))))
        self.sd=sha(self.receipt);self.pm=self.base/'pair.json'
        self.pm.write_bytes(canonical(manifest(self.root,self.receipt,self.sd)));self.pd=sha(self.pm)
        self.derived,self.plan,self.report=derive(self.root,self.pm,self.pd,self.receipt,self.sd,self.base/'derived')
        self.dd=sha(self.report)
    def args(self):return (self.root,self.pm,self.pd,self.receipt,self.sd,self.derived,self.report,self.dd)
    def test_verified_and_staged_both_roles(self):
        self.assertEqual(verify(*self.args()),self.plan)
        for role in ROLES:
            dst=self.base/role
            result=stage_role(*self.args(),role,dst,authorized=True)
            self.assertFalse(result['service_installed'])
            self.assertEqual(inventory(dst),self.plan['retained'][role])
        verify(*self.args())
    def test_tampered_derivative(self):
        (self.derived/ROLES[0]/(ROLES[0]+'.exe')).write_bytes(b'changed')
        with self.assertRaises(ValueError):verify(*self.args())
    def test_tampered_original(self):
        (self.root/ROLES[1]/(ROLES[1]+'.exe')).write_bytes(b'changed')
        with self.assertRaises(ValueError):verify(*self.args())
    def test_wrong_digest(self):
        self.dd='0'*64
        with self.assertRaises(ValueError):verify(*self.args())
    def test_forged_authorization_rejected_even_with_new_digest(self):
        self.plan['installation_authorized']=True
        self.report.write_bytes(canonical(self.plan));self.dd=sha(self.report)
        with self.assertRaises(ValueError):verify(*self.args())
    def test_occupied_destination_untouched(self):
        dst=self.base/'occupied';dst.mkdir();(dst/'keep').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):stage_role(*self.args(),ROLES[1],dst,authorized=True)
        self.assertEqual((dst/'keep').read_bytes(),b'keep')
    def test_no_authorization_or_inside_source(self):
        with self.assertRaises(PermissionError):stage_role(*self.args(),ROLES[1],self.base/'new')
        with self.assertRaises(ValueError):stage_role(*self.args(),ROLES[1],self.root/'new',authorized=True)
if __name__=='__main__':unittest.main(verbosity=2)
