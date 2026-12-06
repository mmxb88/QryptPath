"""Administrative entry point integration using real synthetic SQLCipher stores."""
import contextlib,io,json,os,secrets,unittest
from pathlib import Path
import msp_coordinated_backup_lab as fixtures
from qryptpath.msp_recovery_admin import execute,main,KEY_NAMES

class AdminTests(unittest.TestCase):
    def setUp(self):
        fixtures.RecoveryTests.setUp(self)
        self.keyroot=self.root/'keys';self.keyroot.mkdir(mode=0o700)
        self.recoveryroot=self.root/'recovery';self.recoveryroot.mkdir(mode=0o700)
        self.recoveryfile=self.recoveryroot/'manifest.key'
        for n,k in self.keys.items():self.put(self.keyroot/KEY_NAMES[n],k)
        self.put(self.recoveryfile,self.recovery)
    def put(self,p,data):
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        with os.fdopen(fd,'wb') as f:f.write(data)
    def command(self,operation,source,destination,*,confirm=True,synthetic=True,recovery=None):
        return execute(operation,source,destination,self.keyroot,recovery or self.recoveryfile,
                       confirmed=confirm,synthetic=synthetic)
    def args(self,operation,source,destination):
        return [operation,'--source',str(source),'--destination',str(destination),
                '--key-directory',str(self.keyroot),'--recovery-key',str(self.recoveryfile),
                '--confirm-offline','--synthetic-only']
    def test_cli_roundtrip(self):
        for op,src,dst in [('backup',self.src,self.copy),('restore',self.copy,self.dst)]:
            out=io.StringIO()
            with contextlib.redirect_stdout(out):self.assertEqual(main(self.args(op,src,dst)),0)
            result=json.loads(out.getvalue())
            self.assertTrue(result['complete'])
            self.assertEqual(result['snapshots'],2);self.assertEqual(result['audit_events'],2)
            self.assertFalse(result['keys_copied'])
        self.assertEqual(fixtures.RecoveryTests.hashes(self,self.src),fixtures.RecoveryTests.hashes(self,self.dst))
    def test_two_explicit_confirmations(self):
        for confirm,synthetic in [(True,False),(False,True),(False,False)]:
            with self.assertRaises(ValueError):self.command('backup',self.src,self.copy,confirm=confirm,synthetic=synthetic)
        self.assertFalse(self.copy.exists())
    def test_wrong_recovery_key_sanitized(self):
        self.command('backup',self.src,self.copy)
        self.recoveryfile.write_bytes(secrets.token_bytes(32))
        err=io.StringIO();out=io.StringIO()
        with contextlib.redirect_stdout(out),contextlib.redirect_stderr(err):
            self.assertEqual(main(self.args('restore',self.copy,self.dst)),2)
        self.assertFalse(json.loads(err.getvalue())['complete'])
        self.assertNotIn(str(self.root),err.getvalue())
        self.assertEqual(out.getvalue(),'');self.assertFalse(self.dst.exists())
    def test_key_inside_database_key_root_refused(self):
        p=self.keyroot/'wrong.key';self.put(p,secrets.token_bytes(32))
        with self.assertRaises(ValueError):self.command('backup',self.src,self.copy,recovery=p)
        self.assertFalse(self.copy.exists())
    def test_recovery_key_inside_source_refused(self):
        p=self.src/'wrong.key';self.put(p,secrets.token_bytes(32))
        with self.assertRaises(ValueError):self.command('backup',self.src,self.copy,recovery=p)
        self.assertFalse(self.copy.exists())
    def test_bad_key_file_size_refused(self):
        (self.keyroot/'workspace.key').write_bytes(b'x'*33)
        with self.assertRaises(ValueError):self.command('backup',self.src,self.copy)
        self.assertFalse(self.copy.exists())

if __name__=='__main__':unittest.main()
