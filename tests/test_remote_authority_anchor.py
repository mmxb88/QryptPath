"""Real TLS 1.3 loopback laboratory. No remote host or permanent hardware."""
import hashlib
from contextlib import contextmanager
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

from qryptpath.msp_remote_authority_anchor import RemoteAuthorityAnchor,RemoteAnchorServer
from qryptpath.msp_authority_state_anchor import AnchoredWitnessStore,fresh_commitment
from qryptpath.msp_witness_authority_ipc import WitnessStore,_send,_read_frame

I='9'*64
A='a'*64
B='b'*64
C='c'*64
S='1'*64


class RemoteLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.certs=Path(tmp.name)
        def openssl(*args):
            subprocess.run(['openssl',*args],cwd=cls.certs,check=True,
                           stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=30)
        openssl('req','-x509','-newkey','rsa:2048','-nodes','-days','2',
                '-subj','/CN=QryptPath fictional laboratory CA','-keyout','ca.key',
                '-out','ca.crt','-addext','basicConstraints=critical,CA:TRUE',
                '-addext','keyUsage=critical,keyCertSign,cRLSign')
        for name,role,serial in [('server','serverAuth','1'),('client','clientAuth','2'),
                                 ('other','clientAuth','3')]:
            openssl('req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+name,
                    '-keyout',name+'.key','-out',name+'.csr')
            ext=cls.certs/(name+'.ext')
            ext.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage='+role+'\n'+
                           ('subjectAltName=DNS:localhost\n' if name=='server' else ''))
            openssl('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key',
                    '-set_serial',serial,'-days','2','-extfile',name+'.ext','-out',name+'.crt')

    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.remote=self.base/'remote'; self.remote.mkdir(mode=0o700)
        self.path=self.remote/'anchor.db'
        self.store=WitnessStore.provision(self.path,b'R'*32,{I:A})
        self.listener=socket.socket(socket.AF_INET,socket.SOCK_STREAM)
        self.addCleanup(self.listener.close)
        self.listener.bind(('127.0.0.1',0)); self.listener.listen(4)
        self.listener.settimeout(8)
        self.port=self.listener.getsockname()[1]
        self.server=self.make_server(self.store)

    def cert(self,name):
        return str(self.certs/(name+'.crt'))

    def key(self,name):
        return str(self.certs/(name+'.key'))

    def pin(self,name):
        return hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(self.cert(name)).read_text())).hexdigest()

    def make_server(self,store):
        return RemoteAnchorServer(store,I,ca_file=self.cert('ca'),cert_file=self.cert('server'),
                                  key_file=self.key('server'),client_pin=self.pin('client'))

    def client(self,name='client',**changes):
        args=dict(ca_file=self.cert('ca'),cert_file=self.cert(name),key_file=self.key(name),
                  server_pin=self.pin('server'),server_name='localhost')
        args.update(changes)
        return RemoteAuthorityAnchor(I,'127.0.0.1',self.port,**args)

    @contextmanager
    def serve(self,count=1,expected=None):
        outcomes=[]; errors=[]
        def run():
            try:
                for _ in range(count): outcomes.append(self.server.serve_once(self.listener))
            except BaseException as exc: errors.append(exc)
        thread=threading.Thread(target=run,daemon=True); thread.start()
        try: yield
        finally:
            thread.join(12)
            self.assertFalse(thread.is_alive())
            self.assertFalse(errors,errors)
            self.assertEqual(len(outcomes),count)
            if expected is not None: self.assertEqual(outcomes,expected)

    def raw(self,request,with_cert=True):
        ctx=ssl.create_default_context(cafile=self.cert('ca'))
        ctx.minimum_version=ssl.TLSVersion.TLSv1_3
        if with_cert: ctx.load_cert_chain(self.cert('client'),self.key('client'))
        with socket.create_connection(('127.0.0.1',self.port),timeout=3) as raw:
            with ctx.wrap_socket(raw,server_hostname='localhost') as tls:
                self.assertEqual(tls.version(),'TLSv1.3')
                _send(tls,request)
                return _read_frame(tls)

    def test_tls_read_and_exact_cas(self):
        c=self.client()
        with self.serve(3,[True,True,True]):
            self.assertEqual(c.read(I),(0,A))
            self.assertEqual(c.advance(I,(0,A),B),(1,B))
            self.assertEqual(c.read(I),(1,B))

    def test_tcp_nodelay_on_both_authenticated_peers(self):
        from qryptpath.msp_remote_authority_anchor import _pin
        options=[]
        def check(tls,expected):
            _pin(tls,expected)
            options.append(tls.getsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY))
        with patch('qryptpath.msp_remote_authority_anchor._pin',side_effect=check):
            with self.serve(expected=[True]):
                self.assertEqual(self.client().read(I),(0,A))
        # TCP_NODELAY is a boolean socket option; Darwin reports a nonzero
        # flag value rather than necessarily the integer 1.
        self.assertEqual(len(options),2)
        self.assertTrue(all(value != 0 for value in options))

    def test_stale_cas_denied(self):
        c=self.client()
        with self.serve(2,[True,False]):
            c.advance(I,(0,A),B)
            with self.assertRaises(PermissionError): c.advance(I,(0,A),C)
        self.assertEqual(self.store.read(I),(1,B))

    def test_wrong_server_pin(self):
        with self.serve(expected=[False]):
            with self.assertRaises(PermissionError): self.client(server_pin=C).read(I)

    def test_wrong_hostname(self):
        with self.serve(expected=[False]):
            with self.assertRaises(ssl.SSLError): self.client(server_name='wrong.invalid').read(I)

    def test_wrong_client_pin_even_with_valid_ca(self):
        with self.serve(expected=[False]):
            with self.assertRaises((OSError,EOFError)): self.client('other').read(I)
        self.assertEqual(self.store.read(I),(0,A))

    def test_missing_client_certificate(self):
        with self.serve(expected=[False]):
            with self.assertRaises((OSError,EOFError)):
                self.raw({'op':'read','identity':I},with_cert=False)

    def test_reset_and_extra_fields_denied(self):
        with self.serve(2,[False,False]):
            self.assertEqual(self.raw({'op':'reset','identity':I}),{'ok':False})
            self.assertEqual(self.raw({'op':'read','identity':I,'extra':True}),{'ok':False})
        self.assertEqual(self.store.read(I),(0,A))

    def test_wrong_identity_denied(self):
        with self.assertRaises(PermissionError): self.client().read(S)
        with self.serve(expected=[False]):
            self.assertEqual(self.raw({'op':'read','identity':S}),{'ok':False})

    def test_lost_reply_preserves_durable_cas(self):
        c=self.client()
        def lose(sock,value):
            if value.get('ok') is True: raise OSError('simulated response loss')
            _send(sock,value)
        with patch('qryptpath.msp_remote_authority_anchor._send',side_effect=lose):
            with self.serve(expected=[False]):
                with self.assertRaises((OSError,EOFError)): c.advance(I,(0,A),B)
        self.server=self.make_server(WitnessStore(self.path,b'R'*32,{I}))
        with self.serve(expected=[True]):
            self.assertEqual(c.read(I),(1,B))

    def test_complete_local_authority_replay_over_tls(self):
        local=self.base/'local'; local.mkdir(mode=0o700)
        store=WitnessStore.provision(local/'authority.db',b'L'*32,{S:A})
        initial=fresh_commitment(store,I)
        # New dedicated authority for this explicitly fresh synthetic case.
        remote=WitnessStore.provision(self.remote/'fresh.db',b'F'*32,{I:initial[1]})
        self.server=self.make_server(remote)
        old=store.path.read_bytes()
        c=self.client()
        with self.serve(6,[True]*6):
            wrapped=AnchoredWitnessStore(store,I,anchor=c)
            wrapped.advance(S,(0,A),B)
            self.assertEqual(wrapped.read(S),(1,B))
            store.path.write_bytes(old)
            with self.assertRaises(PermissionError):
                AnchoredWitnessStore(store,I,anchor=c)
        self.assertEqual(remote.read(I)[0],1)

    def test_unavailable_endpoint(self):
        c=self.client()
        self.listener.close()
        with self.assertRaises(OSError): c.read(I)


if __name__=='__main__':
    unittest.main()
