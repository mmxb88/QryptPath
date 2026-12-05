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
    """Decode only outbound raw handshake messages, with exact lengths."""
    groups=[]; signatures=[]
    current=None; chunks=[]
    def finish():
        if current is None: return
        kind, declared=current
        raw=bytes.fromhex(' '.join(chunks))
        if len(raw)!=declared or len(raw)<4 or int.from_bytes(raw[1:4],'big')!=len(raw)-4:
            raise ValueError('invalid handshake length')
        body=raw[4:]
        if kind=='ServerHello':
            if raw[0]!=2 or len(body)<40: raise ValueError('invalid ServerHello')
            pos=35+body[34]
            if pos+5>len(body): raise ValueError('invalid session ID')
            pos+=3
            size=int.from_bytes(body[pos:pos+2],'big'); pos+=2
            if size!=len(body)-pos: raise ValueError('invalid extensions')
            seen=set()
            while pos<len(body):
                if pos+4>len(body): raise ValueError('truncated extension')
                ext=int.from_bytes(body[pos:pos+2],'big')
                n=int.from_bytes(body[pos+2:pos+4],'big'); pos+=4
                if ext in seen or pos+n>len(body): raise ValueError('invalid extension')
                seen.add(ext); value=body[pos:pos+n]; pos+=n
                if ext==51:
                    if len(value)<4 or int.from_bytes(value[2:4],'big')!=len(value)-4:
                        raise ValueError('invalid server key share')
                    groups.append(int.from_bytes(value[:2],'big'))
        elif kind=='CertificateVerify':
            if raw[0]!=15 or len(body)<4: raise ValueError('invalid CertificateVerify')
            n=int.from_bytes(body[2:4],'big')
            if n!=len(body)-4: raise ValueError('invalid signature length')
            signatures.append([int.from_bytes(body[:2],'big'),n])
    for line in trace.splitlines():
        if re.fullmatch(r'\s+(?:[0-9a-fA-F]{2}\s*)+',line):
            if current is not None: chunks.append(line.strip())
            continue
        finish(); current=None; chunks=[]
        m=re.fullmatch(r'>>> TLS [\d.]+, Handshake \[length ([0-9a-fA-F]+)\], (ServerHello|CertificateVerify)',line.strip())
        if m: current=(m.group(2),int(m.group(1),16))
    finish()
    return groups,signatures

class TraceParserTests(unittest.TestCase):
    def test_outbound_only_and_lengths(self):
        def msg(kind,body,label,direction='>>>'):
            raw=bytes([kind])+len(body).to_bytes(3,'big')+body
            return f'{direction} TLS 1.3, Handshake [length {len(raw):04x}], {label}\n    '+raw.hex(' ')+'\n'
        share=bytes.fromhex('11 ec 00 02 01 02')
        ext=bytes.fromhex('00 33')+len(share).to_bytes(2,'big')+share
        hello=b'\x03\x03'+bytes(32)+b'\x00\x13\x01\x00'+len(ext).to_bytes(2,'big')+ext
        sig=bytes.fromhex('09 05')+(3309).to_bytes(2,'big')+bytes(3309)
        self.assertEqual(observe(msg(2,hello,'ServerHello')+msg(15,sig,'CertificateVerify')),
                         ([4588],[[0x0905,3309]]))
        self.assertEqual(observe(msg(2,hello,'ServerHello','<<<')+msg(15,sig,'CertificateVerify','<<<')),
                         ([],[]))
        with self.assertRaises(ValueError):
            observe(msg(15,sig,'CertificateVerify').rstrip()[:-3])
    def test_missing_trace(self):
        self.assertEqual(observe('unrelated text'),([],[]))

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
              '-tls1_3','-groups',server_group,'-sigalgs','mldsa65','-www','-msg','-msgfile',str(trace),'-naccept','1']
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
                trace_text=trace.read_text()
                groups,signatures=observe(trace_text)
                print('TRACE_HEADERS',json.dumps([line for line in trace_text.splitlines() if 'Handshake [length' in line][:30]),flush=True)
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
                    self.assertEqual(signatures,[[0x0905,3309]])
                else:
                    self.assertEqual(r.returncode,1,r.stderr)
                    cert_error=not chain or root!='root' or host!='qryptpath.local'
                    self.assertIn('BC_TLS_REJECT '+('46 ' if cert_error else '40 '),r.stdout)
                    expected_reason=('certificate unknown' if cert_error else 'no suitable key share' if client_group=='x25519' else 'no shared signature algorithms')
                    self.assertIn(expected_reason,serr.decode(errors='replace').lower())
                    if not cert_error: self.assertEqual(groups,[]); self.assertEqual(signatures,[])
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
