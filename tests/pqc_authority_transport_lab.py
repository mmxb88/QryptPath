"""R7.3b: run the real R6 store/anchor contract over native PQ TLS."""
import hashlib
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import test_remote_authority_anchor as legacy
import pqc_anchor as pq
from qryptpath.msp_witness_authority_ipc import WitnessStore, _read_frame, _send

I,A,B,C,S=legacy.I,legacy.A,legacy.B,legacy.C,legacy.S

class PQAuthorityLab(legacy.RemoteLab):
    @classmethod
    def setUpClass(cls):
        tmp=tempfile.TemporaryDirectory(prefix='qp-authority-')
        cls.addClassCleanup(tmp.cleanup)
        cls.certs=Path(tmp.name)
        def openssl(*args):
            return subprocess.run(['openssl',*args],cwd=cls.certs,check=True,
                capture_output=True,timeout=30,env=dict(os.environ,OPENSSL_CONF=os.devnull))
        openssl('req','-x509','-newkey','ML-DSA-65','-nodes','-days','2',
            '-subj','/CN=QryptPath fictional PQ CA','-keyout','ca.key','-out','ca.crt',
            '-addext','basicConstraints=critical,CA:TRUE',
            '-addext','keyUsage=critical,keyCertSign,cRLSign')
        for name,role,serial in [('server','serverAuth','1'),('client','clientAuth','2'),
                                  ('other','clientAuth','3')]:
            openssl('req','-new','-newkey','ML-DSA-65','-nodes','-subj','/CN='+name,
                '-keyout',name+'.key','-out',name+'.csr')
            (cls.certs/(name+'.ext')).write_text('basicConstraints=critical,CA:FALSE\n'
                'keyUsage=critical,digitalSignature\nextendedKeyUsage='+role+'\n'
                +('subjectAltName=DNS:localhost\n' if name=='server' else ''))
            openssl('x509','-req','-in',name+'.csr','-CA','ca.crt','-CAkey','ca.key',
                '-set_serial',serial,'-days','2','-extfile',name+'.ext','-out',name+'.crt')
        print('PQA_ENV',ssl.OPENSSL_VERSION,openssl('version').stdout.decode().strip(),flush=True)

    def make_server(self,store):
        return pq.PQAnchorServer(store,I,ca_file=self.cert('ca'),cert_file=self.cert('server'),
            key_file=self.key('server'),client_pin=self.pin('client'))

    def client(self,name='client',**changes):
        args=dict(ca_file=self.cert('ca'),cert_file=self.cert(name),key_file=self.key(name),
            server_pin=self.pin('server'),server_name='localhost')
        args.update(changes)
        return pq.PQAuthorityAnchor(I,'127.0.0.1',self.port,**args)

    def raw(self,request,with_cert=True):
        if not with_cert: raise AssertionError('use explicit OpenSSL missing-certificate control')
        c=self.client()
        with socket.create_connection(('127.0.0.1',self.port),timeout=3) as raw:
            with pq._channel(c._lib,raw,False,c._files,c.server_name,c.server_pin) as tls:
                _send(tls,request)
                return _read_frame(tls)

    def test_tcp_nodelay_on_both_authenticated_peers(self):
        original=pq._channel
        options=[]
        def check(lib,raw,*args):
            options.append(raw.getsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY))
            return original(lib,raw,*args)
        with patch.object(pq,'_channel',side_effect=check):
            with self.serve(expected=[True]):
                self.assertEqual(self.client().read(I),(0,A))
        self.assertEqual(len(options),2)
        self.assertTrue(all(v!=0 for v in options))

    def test_wrong_hostname(self):
        with self.serve(expected=[False]):
            with self.assertRaises(PermissionError):
                self.client(server_name='wrong.invalid').read(I)
        self.assertEqual(self.store.read(I),(0,A))

    def _external(self,group,with_cert):
        args=['openssl','s_client','-connect','127.0.0.1:'+str(self.port),'-tls1_3',
            '-groups',group,'-sigalgs','mldsa65','-CAfile',self.cert('ca'),
            '-verify_return_error','-verify_hostname','localhost','-brief','-ign_eof']
        if with_cert: args+=['-cert',self.cert('client'),'-key',self.key('client')]
        with self.serve(expected=[False]):
            r=subprocess.run(args,input=b'',capture_output=True,timeout=8,
                env=dict(os.environ,OPENSSL_CONF=os.devnull))
        self.assertNotEqual(r.returncode,0)
        self.assertEqual(self.store.read(I),(0,A))
        print('PQA_EXTERNAL',group,with_cert,r.returncode,r.stderr.decode(errors='replace'),flush=True)
        return r.stderr.lower()

    def test_missing_client_certificate(self):
        # Native server's mandatory verification must reject before frame dispatch.
        with patch.object(self.server,'_dispatch',side_effect=AssertionError('unexpected dispatch')):
            self._external('X25519MLKEM768',False)

    def test_lost_reply_preserves_durable_cas(self):
        c=self.client()
        def lose(sock,value):
            if value.get('ok') is True: raise OSError('simulated response loss')
            _send(sock,value)
        with patch.object(pq,'_send',side_effect=lose):
            with self.serve(expected=[False]):
                with self.assertRaises((OSError,EOFError)): c.advance(I,(0,A),B)
        self.server=self.make_server(WitnessStore(self.path,b'R'*32,{I}))
        with self.serve(expected=[True]):
            self.assertEqual(c.read(I),(1,B))

    def test_classical_group_refused_before_dispatch(self):
        with patch.object(self.server,'_dispatch',side_effect=AssertionError('unexpected dispatch')):
            self._external('X25519',True)

    def test_wrong_client_cas_no_mutation(self):
        before=self.path.read_bytes()
        with patch.object(self.server,'_dispatch',side_effect=AssertionError('unexpected dispatch')):
            with self.serve(expected=[False]):
                with self.assertRaises((OSError,EOFError)):
                    self.client('other').advance(I,(0,A),B)
        self.assertEqual(self.path.read_bytes(),before)

    def test_wrong_server_pin_cas_no_mutation(self):
        before=self.path.read_bytes()
        with patch.object(self.server,'_dispatch',side_effect=AssertionError('unexpected dispatch')):
            with self.serve(expected=[False]):
                with self.assertRaises(PermissionError):
                    self.client(server_pin=C).advance(I,(0,A),B)
        self.assertEqual(self.path.read_bytes(),before)

    def test_invalid_frame_denied_no_mutation(self):
        before=self.path.read_bytes()
        c=self.client()
        with self.serve(expected=[False]):
            with socket.create_connection(('127.0.0.1',self.port),timeout=3) as raw:
                with pq._channel(c._lib,raw,False,c._files,c.server_name,c.server_pin) as tls:
                    tls.sendall(struct.pack('!I',4097))
                    self.assertEqual(_read_frame(tls),{'ok':False})
        self.assertEqual(self.path.read_bytes(),before)

if __name__=='__main__':
    unittest.main(verbosity=2)
