"""Independent BCJSSE client / OpenSSL server, synthetic loopback only."""
import json
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tempfile
import time
import unittest

SOURCE=Path(__file__).with_name('IndependentBCTLS.java').resolve()
ENV=dict(os.environ,LC_ALL='C',OPENSSL_CONF=os.devnull)
JARS='/opt/bc/*'

def observe(trace):
    # Restrict evidence to server-sent handshake messages.
    groups=[]; signatures=[]
    direction=None; message=None; keyshare=False
    for raw in trace.splitlines():
        line=raw.strip()
        if line.startswith(('Sent Record','Received Record')):
            direction=line.split()[0]; message=None; keyshare=False
        elif re.fullmatch(r'(ServerHello|ClientHello|CertificateVerify), Length=\d+',line):
            message=line.split(',')[0]; keyshare=False
        elif line.startswith('extension_type='):
            keyshare=line.startswith('extension_type=key_share(51),')
        elif direction=='Sent' and message=='ServerHello' and keyshare:
            m=re.fullmatch(r'NamedGroup: ([\w-]+) \((\d+)\)',line)
            if m: groups.append(int(m.group(2)))
        elif direction=='Sent' and message=='CertificateVerify':
            m=re.fullmatch(r'Signature Algorithm: ([\w-]+) \(0x([0-9a-fA-F]+)\)',line)
            if m: signatures.append([m.group(1),int(m.group(2),16)])
    return groups,signatures

class IndependentBCTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix='qp-bctls-')
        cls.addClassCleanup(tmp.cleanup); cls.d=Path(tmp.name)
        def cmd(*args):
            return subprocess.run(args,cwd=cls.d,env=ENV,capture_output=True,check=True,timeout=30)
        cmd('javac','-cp',JARS,'-d',str(cls.d),str(SOURCE))
        print('BCTLS_ENV',json.dumps(dict(openssl=cmd('openssl','version').stdout.decode().strip(),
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

    def exchange(self,expected,server_group='X25519MLKEM768',client_group='X25519MLKEM768',
                 root='root',host='qryptpath.local',sig='mldsa65',chain=True):
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1',0)); port=reservation.getsockname()[1]
        trace=self.d/'trace.txt'; trace.unlink(missing_ok=True)
        args=['openssl','s_server','-accept','127.0.0.1:'+str(port),'-cert','leaf.pem','-key','leaf.key',
              '-tls1_3','-groups',server_group,'-sigalgs','mldsa65','-www','-trace','-msgfile',str(trace),'-naccept','1']
        if chain: args+=['-cert_chain','inter.pem']
        with subprocess.Popen(args,cwd=self.d,env=ENV,stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,stderr=subprocess.PIPE) as server:
            try:
                deadline=time.monotonic()+5; ready=b''
                while b'ACCEPT\n' not in ready:
                    remaining=deadline-time.monotonic()
                    if remaining<=0 or not select.select([server.stdout],[],[],remaining)[0]:
                        raise RuntimeError('server readiness timeout')
                    chunk=os.read(server.stdout.fileno(),4096)
                    if not chunk or len(ready)+len(chunk)>65536: raise RuntimeError('server readiness failure')
                    ready+=chunk
                r=subprocess.run(['java','-cp',str(self.d)+':'+JARS,'IndependentBCTLS',str(port),
                    root+'.pem',host,client_group,sig],cwd=self.d,env=ENV,capture_output=True,text=True,timeout=20)
                _,serr=server.communicate(timeout=5)
                groups,signatures=observe(trace.read_text())
                print('BCTLS_CASE',json.dumps(dict(expected=expected,group=client_group,signature=sig,
                    root=root,host=host,chain=chain,client_exit=r.returncode,server_exit=server.returncode,
                    groups=groups,signatures=signatures,stdout=r.stdout,stderr=r.stderr[-4000:],
                    server_error=serr.decode(errors='replace')[-2000:])),flush=True)
                self.assertIn('BC_TLS_PROVIDERS BCJSSE',r.stdout)
                if expected:
                    self.assertEqual(r.returncode,0,r.stderr)
                    self.assertEqual(server.returncode,0)
                    self.assertIn('BC_TLS_ACCEPT TLSv1.3 HTTP200',r.stdout)
                    self.assertEqual(groups,[4588 if server_group=='X25519MLKEM768' else 29])
                    self.assertEqual(len(signatures),1)
                    self.assertEqual(signatures[0][0].lower(),'mldsa65')
                    self.assertEqual(signatures[0][1],0x0905)
                else:
                    self.assertEqual(r.returncode,1,r.stderr)
                    self.assertIn('BC_TLS_REJECT',r.stdout)
                    self.assertNotIn('BC_TLS_ACCEPT',r.stdout)
            finally:
                if server.poll() is None: server.kill(); server.wait(timeout=5)
    def test_hybrid(self): self.exchange(True)
    def test_classical_kex_control(self): self.exchange(True,server_group='X25519',client_group='x25519')
    def test_wrong_identity(self): self.exchange(False,host='wrong.local')
    def test_untrusted_root(self): self.exchange(False,root='other')
    def test_missing_intermediate(self): self.exchange(False,chain=False)
    def test_no_classical_kex_fallback(self): self.exchange(False,client_group='x25519')
    def test_no_classical_signature_fallback(self): self.exchange(False,sig='ecdsa_secp256r1_sha256')

if __name__=='__main__': unittest.main(verbosity=2)
