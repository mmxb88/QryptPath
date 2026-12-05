"""Disposable SWTPM only; no hardware or actual user credentials."""
import secrets
import subprocess
import unittest
from unittest.mock import patch
import tpm_sim_authority_lab as fixture
from tpm_protected_nv import ProtectedNV,ProtectedAnchor,INDEX,validate_public

I,A,B='1'*64,'3'*64,'4'*64

class Lab(unittest.TestCase):
    def setUp(self):
        fixture.Lab.setUp(self)
        self.owner=secrets.token_hex(16).encode()
        self.index=secrets.token_hex(16).encode()
        self.owner_file=self.base/'owner.auth'
        self.owner_file.write_bytes(self.owner); self.owner_file.chmod(0o600)
        self.command('changeauth','-c','o','file:'+str(self.owner_file))
        self.nv=ProtectedNV(self.sock,self.index)
        self.anchor=ProtectedAnchor(self.base/'protected.json',I,self.nv)

    start=fixture.Lab.start
    stop=fixture.Lab.stop

    def command(self,tool,*args,data=None,expected=True):
        r=subprocess.run(['/usr/bin/tpm2_'+tool,'-T','swtpm:path='+str(self.sock),*args],
                         input=data,capture_output=True,timeout=5)
        self.assertEqual(r.returncode==0,expected,tool+' unexpected command result')
        return r.stdout

    def init(self):
        self.anchor.initialize(A,owner_secret=self.owner)

    def test_exact_authenticated_cas(self):
        self.init()
        self.assertEqual(self.anchor.read(I),(0,A))
        self.assertEqual(self.anchor.advance(I,(0,A),B),(1,B))
        self.assertEqual(self.anchor.read(I),(1,B))

    def test_empty_and_wrong_index_auth(self):
        self.init(); head=self.nv.read()
        self.command('nvextend','-C',INDEX,'-i','-',INDEX,data=b'\x42'*32,expected=False)
        self.command('nvread','-C',INDEX,'-s','32',INDEX,expected=False)
        wrong=ProtectedNV(self.sock,b'0'*32)
        with self.assertRaises(PermissionError): wrong.extend(b'\x42'*32)
        with self.assertRaises(PermissionError): wrong.read()
        self.assertEqual(self.nv.read(),head)

    def test_owner_cannot_read_or_extend(self):
        self.init(); head=self.nv.read()
        for tool,args in (('nvread',('-s','32')),('nvextend',('-i','-'))):
            self.command(tool,'-C','o','-P','file:'+str(self.owner_file),
                *args,INDEX,data=b'\x42'*32 if tool=='nvextend' else None,expected=False)
        self.assertEqual(self.nv.read(),head)

    def test_unauthenticated_delete_refused(self):
        self.init(); head=self.nv.read()
        self.command('nvundefine','-C','o',INDEX,expected=False)
        self.assertEqual(self.nv.read(),head)

    def test_wrong_owner_and_equal_secrets(self):
        with self.assertRaises(PermissionError):
            self.anchor.initialize(A,owner_secret=b'0'*32)
        with self.assertRaises(PermissionError):
            self.anchor.initialize(A,owner_secret=self.index)
        self.assertFalse(self.anchor.path.exists())
        self.init()

    def test_wrong_nv_public_profile(self):
        self.command('nvdefine','-C','o','-P','file:'+str(self.owner_file),
            '-s','32','-g','sha256','-a','nt=extend|ownerread|ownerwrite',INDEX)
        with self.assertRaises(PermissionError): self.nv.check(False)

    def test_name_tampering(self):
        self.init()
        raw=self.nv._call('nvreadpublic',INDEX)
        validate_public(raw,True)
        pos=raw.index(b'name: ')+6
        bad=raw[:pos]+(b'1' if raw[pos:pos+1]==b'0' else b'0')+raw[pos+1:]
        with self.assertRaises(PermissionError): validate_public(bad,True)

    def test_completed_commit_survives_restart(self):
        self.init(); self.anchor.advance(I,(0,A),B)
        head=self.nv.read()
        self.stop(); self.start()
        opened=ProtectedAnchor(self.anchor.path,I,ProtectedNV(self.sock,self.index))
        self.assertEqual(opened.nv.read(),head)
        self.assertEqual(opened.read(I),(1,B))

    def test_lost_acknowledgment_after_actual_extend(self):
        self.init(); saved=self.anchor.path.read_bytes(); head=self.nv.read()
        extend=self.nv.extend
        def lose(raw):
            extend(raw)
            raise OSError('synthetic lost acknowledgment after TPM extend')
        with patch.object(self.nv,'extend',side_effect=lose):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertNotEqual(self.nv.read(),head)
        self.assertEqual(self.anchor.path.read_bytes(),saved)
        self.stop(); self.start()
        opened=ProtectedAnchor(self.anchor.path,I,ProtectedNV(self.sock,self.index))
        with self.assertRaises(PermissionError): opened.read(I)
        with self.assertRaises(PermissionError): opened.advance(I,(0,A),B)

    def test_local_commit_failure(self):
        self.init(); saved=self.anchor.path.read_bytes(); head=self.nv.read()
        with patch.object(self.anchor,'write',side_effect=OSError('synthetic commit failure')):
            with self.assertRaises(OSError): self.anchor.advance(I,(0,A),B)
        self.assertNotEqual(self.nv.read(),head)
        self.assertEqual(self.anchor.path.read_bytes(),saved)
        with self.assertRaises(PermissionError): self.anchor.read(I)

    def test_missing_history_no_reprovision(self):
        self.init(); head=self.nv.read()
        self.anchor.path.unlink()
        with self.assertRaises(PermissionError): self.anchor.initialize(B,owner_secret=self.owner)
        self.assertEqual(self.nv.read(),head)

if __name__=='__main__':
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Lab)
    assert suite.countTestCases()==11
    r=unittest.TextTestRunner(verbosity=2).run(suite)
    if not r.wasSuccessful() or r.testsRun!=11 or r.skipped or r.expectedFailures:
        raise SystemExit(1)
