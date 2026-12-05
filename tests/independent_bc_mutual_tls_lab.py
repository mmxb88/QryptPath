"""Mutual ML-DSA TLS: OpenSSL client / BCJSSE server, synthetic loopback."""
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

SOURCE=Path(__file__).with_name('IndependentBCMutualServer.java').resolve()

class MutualTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix='qp-bctls-')
        cls.addClassCleanup(tmp.cleanup); cls.d=Path(tmp.name)
        def cmd(*args):
            return subprocess.run(args,cwd=cls.d,env=ENV,capture_output=True,check=True,timeout=30)
        cmd('javac','-cp',JARS,'-d',str(cls.d),str(SOURCE))
        print('MUTUAL_ENV',json.dumps(dict(openssl=cmd('openssl','version').stdout.decode().strip(),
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

        for name,parent,serial in (('client','inter','4'),('wrong','inter','5'),('foreign','other','6')):
            cmd('openssl','req','-new','-newkey','ML-DSA-65','-nodes','-keyout',name+'.key',
                '-out',name+'.csr','-subj','/CN='+name+'.qryptpath.local')
            (cls.d/(name+'.ext')).write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectAltName=DNS:'+name+'.qryptpath.local\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
            cmd('openssl','x509','-req','-in',name+'.csr','-CA',parent+'.pem','-CAkey',parent+'.key',
                '-set_serial',serial,'-days','1','-extfile',name+'.ext','-out',name+'.pem')

    def exchange(self,kind,client='client',chain=True,group='X25519MLKEM768'):
        trace=self.d/'mutual-trace.txt'; trace.unlink(missing_ok=True)
        with subprocess.Popen(['java','-cp',str(self.d)+':'+JARS,'IndependentBCMutualServer',
                'leaf.pk8','client.pem','X25519MLKEM768','yes'],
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
                if not m: raise RuntimeError('invalid readiness: '+repr(ready))
                port=int(m.group(1))
                self.assertTrue(1<=port<=65535)
                args=['openssl','s_client','-connect','127.0.0.1:'+str(port),'-servername','qryptpath.local',
                    '-tls1_3','-groups',group,'-sigalgs','mldsa65','-CAfile','root.pem',
                    '-no-CApath','-no-CAstore','-verify_return_error','-verify_hostname','qryptpath.local',
                    '-brief','-msg','-msgfile',str(trace),'-ign_eof']
                if client:
                    args+=['-cert',client+'.pem','-key',client+'.key']
                    if chain and client!='foreign': args+=['-cert_chain','inter.pem']
                r=subprocess.run(args,cwd=self.d,env=ENV,input=b'GET / HTTP/1.0\r\n\r\n',
                    capture_output=True,timeout=20)
                sout,serr=server.communicate(timeout=8)
                stdout=r.stdout.decode(errors='replace'); stderr=r.stderr.decode(errors='replace')
                sout=sout.decode(errors='replace'); serr=serr.decode(errors='replace')
                raw=trace.read_text()
                inbound='\n'.join(('>>>'+l[3:] if l.startswith('<<<') else
                    '<<<'+l[3:] if l.startswith('>>>') else l) for l in raw.splitlines())
                groups,server_signatures=observe(inbound)
                outgoing_groups,client_signatures=observe(raw)
                self.assertEqual(outgoing_groups,[])
                print('MUTUAL_CASE',json.dumps(dict(kind=kind,client=client,chain=chain,group=group,
                    groups=groups,server_signatures=server_signatures,client_signatures=client_signatures,
                    client_exit=r.returncode,server_exit=server.returncode,client_stdout=stdout[:1024],
                    client_stderr=stderr[-3000:],server_stdout=sout,server_stderr=serr[-3000:])),flush=True)
                if kind=='accept':
                    self.assertEqual(r.returncode,0,stderr)
                    self.assertEqual(server.returncode,0,serr)
                    self.assertIn('BC_CLIENT_IDENTITY_ACCEPT',sout)
                    self.assertIn('BC_MUTUAL_ACCEPT TLSv1.3 HTTP200',sout)
                    self.assertIn('Verification: OK',stderr)
                    self.assertIn('Protocol version: TLSv1.3',stderr)
                    self.assertEqual(stdout,'HTTP/1.0 200 ok\r\nContent-Length: 2\r\n\r\nOK')
                    self.assertEqual(groups,[4588])
                    self.assertEqual(server_signatures,[[0x0905,3309]])
                    self.assertEqual(client_signatures,[[0x0905,3309]])
                else:
                    self.assertNotIn('BC_MUTUAL_ACCEPT',sout)
                    self.assertNotIn('BC_CLIENT_IDENTITY_ACCEPT',sout)
                    self.assertNotIn('HTTP/1.0 200',stdout)
                    if kind=='identity':
                        self.assertEqual(server.returncode,2,serr)
                        self.assertIn('BC_CLIENT_IDENTITY_REJECT',sout)
                        self.assertEqual(groups,[4588])
                        self.assertEqual(server_signatures,[[0x0905,3309]])
                        self.assertEqual(client_signatures,[[0x0905,3309]])
                    else:
                        self.assertEqual(server.returncode,1,serr)
                        self.assertNotEqual(r.returncode,0,stderr)
                        self.assertIn('BC_SERVER_REJECT ',sout)
                        if kind=='missing':
                            self.assertIn('BC_SERVER_REJECT 116 ',sout)
                            self.assertEqual(client_signatures,[])
                        elif kind=='trust':
                            self.assertIn('BC_SERVER_REJECT 46 ',sout)
                        elif kind=='group':
                            self.assertIn('BC_SERVER_REJECT 40 ',sout)
                            self.assertEqual(groups,[])
                            self.assertEqual(server_signatures,[])
                            self.assertEqual(client_signatures,[])
            finally:
                if server.poll() is None: server.kill(); server.wait(timeout=5)

    def test_authorized_client(self): self.exchange('accept')
    def test_missing_client(self): self.exchange('missing',client=None)
    def test_untrusted_client(self): self.exchange('trust',client='foreign')
    def test_missing_client_intermediate(self): self.exchange('trust',chain=False)
    def test_other_trusted_client(self): self.exchange('identity',client='wrong')
    def test_classical_group_refusal(self): self.exchange('group',group='X25519')

if __name__=='__main__': unittest.main(verbosity=2)
