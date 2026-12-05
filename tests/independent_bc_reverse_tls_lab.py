"""Reverse direction: OpenSSL client / BCJSSE server, synthetic loopback."""
import json
import os
from pathlib import Path
import re
import select
import subprocess
import tempfile
import time
import unittest
from independent_bc_tls_lab import observe, ENV, JARS

SOURCE=Path(__file__).with_name('IndependentBCServer.java').resolve()

class ReverseTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix='qp-bctls-')
        cls.addClassCleanup(tmp.cleanup); cls.d=Path(tmp.name)
        def cmd(*args):
            return subprocess.run(args,cwd=cls.d,env=ENV,capture_output=True,check=True,timeout=30)
        cmd('javac','-cp',JARS,'-d',str(cls.d),str(SOURCE))
        print('REVERSE_ENV',json.dumps(dict(openssl=cmd('openssl','version').stdout.decode().strip(),
            java=cmd('java','-version').stderr.decode().strip())),flush=True)
        for name in ('root','other'):
            cmd('openssl','req','-x509','-newkey','ML-DSA-65','-nodes','-keyout',name+'.key','-out',name+'.pem',
                '-subj','/CN=QryptPath fictional '+name,'-days','2','-addext','basicConstraints=critical,CA:TRUE,pathlen:1',
                '-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash')
        for name,parent,serial,subject,extension in (
            ('inter','root','2','QryptPath fictional intermediate','basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'),
            ('leaf','inter','3','qryptpath.local','basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:qryptpath.local\n')):
            cmd('openssl','req','-new','-newkey','ML-DSA-65','-nodes','-keyout',name+'.key','-out',name+'.csr','-subj','/CN='+subject)
            (cls.d/(name+'.ext')).write_text(extension+'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
            cmd('openssl','x509','-req','-in',name+'.csr','-CA',parent+'.pem','-CAkey',parent+'.key',
                '-set_serial',serial,'-days','1','-extfile',name+'.ext','-out',name+'.pem')

        cmd('openssl','pkcs8','-topk8','-nocrypt','-in','leaf.key','-outform','DER','-out','leaf.pk8')

    def exchange(self,expected,server_group='X25519MLKEM768',client_group='X25519MLKEM768',
                 root='root',host='qryptpath.local',sig='mldsa65',chain=True,reason=None):
        trace=self.d/'reverse-trace.txt'; trace.unlink(missing_ok=True)
        with subprocess.Popen(['java','-cp',str(self.d)+':'+JARS,'IndependentBCServer',
                'leaf.pk8','inter.pem',server_group,'yes' if chain else 'no'],
                cwd=self.d,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as server:
            try:
                deadline=time.monotonic()+10; ready=b''
                while b'\n' not in ready:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not select.select([server.stdout],[],[],remaining)[0]:
                        raise RuntimeError('server readiness timeout')
                    chunk=os.read(server.stdout.fileno(),4096)
                    if not chunk or len(ready)+len(chunk)>65536: raise RuntimeError('invalid readiness')
                    ready+=chunk
                m=re.fullmatch(rb'BC_SERVER_READY (\d+) BCJSSE 1\.87\r?\n',ready)
                if not m: raise RuntimeError('invalid provider or readiness: '+repr(ready))
                port=int(m.group(1))
                self.assertTrue(1<=port<=65535)
                args=['openssl','s_client','-connect','127.0.0.1:'+str(port),'-servername','qryptpath.local',
                    '-tls1_3','-groups',client_group,'-sigalgs',sig,'-CAfile',root+'.pem',
                    '-no-CApath','-no-CAstore','-verify_return_error','-verify_hostname',host,
                    '-brief','-msg','-msgfile',str(trace),'-ign_eof']
                r=subprocess.run(args,cwd=self.d,env=ENV,input=b'GET / HTTP/1.0\r\n\r\n',
                    capture_output=True,timeout=20)
                sout,serr=server.communicate(timeout=8)
                stdout=r.stdout.decode(errors='replace'); stderr=r.stderr.decode(errors='replace')
                sout=sout.decode(errors='replace'); serr=serr.decode(errors='replace')
                # The client trace observes the server messages as inbound.
                raw=trace.read_text()
                reversed_trace='\n'.join(('>>>'+l[3:] if l.startswith('<<<') else
                    '<<<'+l[3:] if l.startswith('>>>') else l) for l in raw.splitlines())
                groups,signatures=observe(reversed_trace)
                print('REVERSE_CASE',json.dumps(dict(expected=expected,group=client_group,signature=sig,
                    root=root,host=host,chain=chain,groups=groups,signatures=signatures,
                    client_exit=r.returncode,server_exit=server.returncode,client_stdout=stdout[:1024],
                    client_stderr=stderr[-4000:],server_stdout=sout,server_stderr=serr[-4000:])),flush=True)
                if expected:
                    self.assertEqual(r.returncode,0,stderr)
                    self.assertEqual(server.returncode,0,serr)
                    self.assertIn('BC_SERVER_ACCEPT TLSv1.3 HTTP200',sout)
                    self.assertIn('Verification: OK',stderr)
                    self.assertIn('Protocol version: TLSv1.3',stderr)
                    self.assertTrue(stdout.startswith('HTTP/1.0 200 ok\r\n'))
                    self.assertTrue(stdout.endswith('\r\n\r\nOK'))
                    self.assertEqual(groups,[4588 if server_group=='X25519MLKEM768' else 29])
                    self.assertEqual(signatures,[[0x0905,3309]])
                else:
                    self.assertNotEqual(r.returncode,0,stderr)
                    self.assertEqual(server.returncode,1,serr)
                    self.assertNotIn('BC_SERVER_ACCEPT',sout)
                    self.assertNotIn('HTTP/1.0 200',stdout)
                    self.assertIn('BC_SERVER_REJECT ',sout)
                    self.assertIn(reason,stderr.lower())
                    if reason=='handshake failure':
                        self.assertIn('BC_SERVER_REJECT 40 ',sout)
                        self.assertEqual(groups,[])
                        self.assertEqual(signatures,[])
            finally:
                if server.poll() is None: server.kill(); server.wait(timeout=5)

    def test_hybrid(self): self.exchange(True)
    def test_classical_kex_control(self): self.exchange(True,server_group='x25519',client_group='X25519')
    def test_wrong_identity(self): self.exchange(False,host='wrong.local',reason='hostname mismatch')
    def test_untrusted_root(self): self.exchange(False,root='other',reason='unable to get local issuer certificate')
    def test_missing_intermediate(self): self.exchange(False,chain=False,reason='unable to get local issuer certificate')
    def test_no_classical_kex_fallback(self): self.exchange(False,client_group='X25519',reason='handshake failure')
    def test_no_classical_signature_fallback(self): self.exchange(False,sig='ecdsa_secp256r1_sha256',reason='handshake failure')

if __name__=='__main__': unittest.main(verbosity=2)
