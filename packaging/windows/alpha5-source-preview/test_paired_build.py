"""Pair integrity tests with inert bytes only; actual freezing is a separate gate."""
import json,tempfile,unittest
from pathlib import Path
from paired_build import canonical,manifest,validate,copy_verified,ROLES,CLIENT_COMMIT
from stage_local_build import inventory,LOCK_SHA,sha
from local_build import SOURCE_SHA

class Tests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.base=Path(t.name);self.root=self.base/'pair';self.root.mkdir()
        self.client=self.root/ROLES[0];self.client.mkdir()
        self.server=self.root/ROLES[1];self.server.mkdir()
        for role in ROLES:(self.root/role/(role+'.exe')).write_bytes(b'inert test bytes')
        (self.client/'collectors').mkdir()
        (self.client/'collectors/msp_windows_certificates_v2.ps1').write_bytes(b'inert test bytes')
        (self.server/'sqlcipher.pyd').write_bytes(b'inert test bytes')
        self.receipt=self.base/'server.json'
        self.receipt.write_bytes(canonical(dict(schema=1,kind='unsigned-local-synthetic-build',
            source_sha256=SOURCE_SHA,wheel_lock_sha256=LOCK_SHA,files=inventory(self.server))))
        self.sdigest=sha(self.receipt)
        self.plan=manifest(self.root,self.receipt,self.sdigest)
        self.report=self.base/'pair.json';self.report.write_bytes(canonical(self.plan));self.digest=sha(self.report)
    def verify(self):
        return validate(self.root,self.report,self.digest,self.receipt,self.sdigest)
    def test_valid_pair(self):
        self.assertEqual(self.verify(),self.plan)
        self.assertEqual(self.plan['client_commit'],CLIENT_COMMIT)
        self.assertFalse(self.plan['installation_authorized'])
    def test_client_tamper(self):
        (self.client/(ROLES[0]+'.exe')).write_bytes(b'changed')
        with self.assertRaises(ValueError):self.verify()
    def test_server_tamper(self):
        (self.server/'sqlcipher.pyd').write_bytes(b'changed')
        with self.assertRaises(ValueError):self.verify()
    def test_sqlcipher_client_refused(self):
        (self.client/'SQLCipher.dll').write_bytes(b'inert')
        with self.assertRaisesRegex(ValueError,'SQLCipher filename'):manifest(self.root,self.receipt,self.sdigest)
    def test_extra_root_refused(self):
        (self.root/'extra').write_bytes(b'inert')
        with self.assertRaises(ValueError):self.verify()
    def test_copy_no_overwrite(self):
        dst=self.base/'copy'
        rows=inventory(self.server);copy_verified(self.server,dst,rows)
        self.assertEqual(inventory(dst),rows)
        with self.assertRaises(FileExistsError):copy_verified(self.server,dst,rows)
        self.assertEqual(inventory(dst),rows)
    def test_manifest_authorization_cannot_change(self):
        self.plan['installation_authorized']=True
        self.report.write_bytes(canonical(self.plan));self.digest=sha(self.report)
        with self.assertRaises(ValueError):self.verify()
    def test_wrong_digest(self):
        self.digest='0'*64
        with self.assertRaises(ValueError):self.verify()
if __name__=='__main__':unittest.main(verbosity=2)
