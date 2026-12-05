"""R7.2 independent GnuTLS/OpenSSL TLS 1.3, fixed Unix socket, synthetic PKI."""
import ctypes as C
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

ENV=dict(os.environ,LC_ALL='C',OPENSSL_CONF=os.devnull)
LIB=C.CDLL('libgnutls.so.30')
P=C.c_void_p
I=C.c_int
U=C.c_uint
S=C.c_char_p

def bind(name,result,*args):
    f=getattr(LIB,'gnutls_'+name)
    f.restype=result; f.argtypes=args
    return f

def checked(code):
    if code<0:
        raise RuntimeError('GnuTLS setup: '+str(code))
    return code

def normalized(name):
    return name.upper().replace('-','').replace('_','')

def available(list_name,get_name):
    entries=bind(list_name,C.POINTER(I))()
    name=bind(get_name,S,I)
    out={}
    for i in range(256):
        if not entries[i]: return out
        label=name(entries[i]).decode()
        out[normalized(label)]=label
    raise RuntimeError('unexpected algorithm inventory')

def admit():
    signs=available('sign_list','sign_get_name')
    groups=available('group_list','group_get_name')
    print('MLDSA_ENV',json.dumps(dict(gnutls=bind('check_version',S,S)(None).decode(),
          openssl=run('version').stdout.decode().strip(),signatures=signs,groups=groups)),flush=True)
    if 'MLDSA65' not in signs or 'X25519MLKEM768' not in groups:
        raise RuntimeError('independent backend missing required ML-DSA/hybrid capabilities')
    return signs['MLDSA65'],groups['X25519MLKEM768']

def run(*args,**kwargs):
    return subprocess.run(['openssl',*args],env=ENV,capture_output=True,timeout=15,check=True,**kwargs)

def client(sock,ca,host,group,sig):
    sess=P(); creds=P()
    checked(bind('certificate_allocate_credentials',I,C.POINTER(P))(C.byref(creds)))
    try:
        checked(bind('certificate_set_x509_trust_file',I,P,S,I)(creds,os.fsencode(ca),1))
        checked(bind('init',I,C.POINTER(P),U)(C.byref(sess),2))
        try:
            priority=('NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-'+group+
                      ':-SIGN-ALL:+SIGN-'+sig).encode()
            checked(bind('priority_set_direct',I,P,S,P)(sess,priority,None))
            checked(bind('credentials_set',I,P,I,P)(sess,1,creds))
            bind('session_set_verify_cert',None,P,S,U)(sess,host.encode(),0)
            bind('handshake_set_timeout',None,P,U)(sess,5000)
            bind('record_set_timeout',None,P,U)(sess,5000)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(5)
                conn.connect(sock)
                conn.settimeout(None)
                bind('transport_set_int2',None,P,I,I)(sess,conn.fileno(),conn.fileno())
                code=bind('handshake',I,P)(sess)
                if code<0:
                    return dict(code=code,reason=bind('strerror',S,I)(code).decode(),
                        verify_status=bind('session_get_verify_cert_status',U,P)(sess),
                        http=False,group=None,signature=None)
                actual_group=bind('group_get_name',S,I)(bind('group_get',I,P)(sess)).decode()
                actual_sig=bind('sign_get_name',S,I)(bind('sign_algorithm_get',I,P)(sess)).decode()
                protocol=bind('protocol_get_name',S,I)(bind('protocol_get_version',I,P)(sess)).decode()
                verify=U()
                checked(bind('certificate_verify_peers3',I,P,S,C.POINTER(U))(sess,host.encode(),C.byref(verify)))
                if verify.value:
                    raise RuntimeError('post-handshake certificate verification failed')
                request=b'GET / HTTP/1.0\r\n\r\n'
                sent=bind('record_send',C.c_ssize_t,P,S,C.c_size_t)(sess,request,len(request))
                if sent!=len(request): raise RuntimeError('incomplete application request')
                data=bytearray(); buf=C.create_string_buffer(4096)
                receive=bind('record_recv',C.c_ssize_t,P,P,C.c_size_t)
                while len(data)<65536:
                    n=receive(sess,buf,len(buf))
                    if n<=0: break
                    data.extend(buf.raw[:n])
                    if b'\r\n\r\n' in data: break
                bind('bye',I,P,I)(sess,1)
                return dict(code=code,verify_status=verify.value,group=actual_group,
                    signature=actual_sig,protocol=protocol,http=data.startswith(b'HTTP/1.0 200 ok\r\n'))
        finally: bind('deinit',None,P)(sess)
    finally: bind('certificate_free_credentials',None,P)(creds)

class IndependentLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sig,cls.hybrid=admit()
        tmp=tempfile.TemporaryDirectory(prefix='qp-mldsa-')
        cls.addClassCleanup(tmp.cleanup)
        cls.d=Path(tmp.name)
        def cmd(*args): return run(*args,cwd=cls.d)
        for ca in ('root','other'):
            cmd('req','-x509','-newkey','ML-DSA-65','-nodes','-keyout',ca+'.key','-out',ca+'.pem',
                '-subj','/CN=QryptPath synthetic '+ca,'-days','1','-addext','basicConstraints=critical,CA:TRUE',
                '-addext','keyUsage=critical,keyCertSign,cRLSign')
        cmd('req','-new','-newkey','ML-DSA-65','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN=qryptpath.local')
        (cls.d/'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:qryptpath.local\n')
        cmd('x509','-req','-in','leaf.csr','-CA','root.pem','-CAkey','root.key','-set_serial','2',
            '-days','1','-extfile','leaf.ext','-out','leaf.pem')

    def exchange(self,server_group,client_group,*,ca='root',host='qryptpath.local',sig=None):
        sock=str(self.d/'tls.sock')
        with subprocess.Popen(['openssl','s_server','-unix',sock,'-cert','leaf.pem','-key','leaf.key',
                '-tls1_3','-groups',server_group,'-sigalgs','mldsa65','-www','-naccept','1'],
                cwd=self.d,env=ENV,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE) as server:
            try:
                deadline=time.monotonic()+5
                while not Path(sock).is_socket():
                    if server.poll() is not None or time.monotonic()>=deadline:
                        raise RuntimeError('server unavailable')
                    time.sleep(.02)
                r=client(sock,self.d/(ca+'.pem'),host,client_group,sig or self.sig)
                _,err=server.communicate(timeout=5)
                r['server_exit']=server.returncode
                print('MLDSA_CASE',json.dumps(r,sort_keys=True),flush=True)
                return r
            finally:
                if server.poll() is None: server.kill(); server.wait(timeout=5)
                Path(sock).unlink(missing_ok=True)

    def positive(self,group,client_group):
        r=self.exchange(group,client_group)
        self.assertEqual(r['code'],0)
        self.assertEqual(r['server_exit'],0)
        self.assertEqual(r['verify_status'],0)
        self.assertEqual(r['protocol'],'TLS1.3')
        self.assertEqual(normalized(r['signature']),'MLDSA65')
        self.assertEqual(normalized(r['group']),normalized(group))
        self.assertTrue(r['http'])

    def test_mldsa_classical_kex_control(self):
        self.positive('X25519','X25519')

    def test_mldsa_hybrid(self):
        self.positive('X25519MLKEM768',self.hybrid)

    def test_wrong_identity(self):
        r=self.exchange('X25519MLKEM768',self.hybrid,host='wrong.local')
        self.assertLess(r['code'],0); self.assertNotEqual(r['verify_status'],0); self.assertFalse(r['http'])

    def test_untrusted_root(self):
        r=self.exchange('X25519MLKEM768',self.hybrid,ca='other')
        self.assertLess(r['code'],0); self.assertNotEqual(r['verify_status'],0); self.assertFalse(r['http'])

    def test_no_classical_kex_fallback(self):
        r=self.exchange('X25519MLKEM768','X25519')
        self.assertLess(r['code'],0); self.assertFalse(r['http'])

    def test_no_classical_signature_fallback(self):
        r=self.exchange('X25519MLKEM768',self.hybrid,sig='ECDSA-SECP256R1-SHA256')
        self.assertLess(r['code'],0); self.assertFalse(r['http'])

if __name__=='__main__': unittest.main(verbosity=2)
