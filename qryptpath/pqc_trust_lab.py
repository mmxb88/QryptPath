"""Local trust-chain qualification and independent classical control via GnuTLS."""
import ctypes as C
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path


def _gnutls_client(sock, ca):
    lib = C.CDLL('libgnutls.so.30')
    ptr, num, string = C.c_void_p, C.c_int, C.c_char_p
    def bind(name, result, *args):
        f = getattr(lib, 'gnutls_' + name)
        f.restype = result; f.argtypes = args
        return f
    def checked(code):
        if code < 0: raise RuntimeError('GnuTLS setup: ' + str(code))
    session, creds = ptr(), ptr()
    version = bind('check_version', string, string)(None).decode()
    group_list = bind('group_list', C.POINTER(num))()
    group_name = bind('group_get_name', string, num)
    groups = []; i = 0
    while group_list[i]:
        groups.append(group_name(group_list[i]).decode()); i += 1
    checked(bind('certificate_allocate_credentials', num, C.POINTER(ptr))(C.byref(creds)))
    try:
        checked(bind('certificate_set_x509_trust_file', num, ptr, string, num)(creds, os.fsencode(ca), 1))
        checked(bind('init', num, C.POINTER(ptr), C.c_uint)(C.byref(session), 2))
        try:
            checked(bind('priority_set_direct', num, ptr, string, ptr)(session, b'NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519', None))
            checked(bind('credentials_set', num, ptr, num, ptr)(session, 1, creds))
            bind('session_set_verify_cert', None, ptr, string, C.c_uint)(session, b'qryptpath.local', 0)
            bind('handshake_set_timeout', None, ptr, C.c_uint)(session, 5000)
            bind('record_set_timeout', None, ptr, C.c_uint)(session, 5000)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                conn.connect(sock)
                bind('transport_set_int2', None, ptr, num, num)(session, conn.fileno(), conn.fileno())
                code = bind('handshake', num, ptr)(session)
                group = None
                if code == 0:
                    group = group_name(bind('group_get', num, ptr)(session)).decode()
                    bind('bye', num, ptr, num)(session, 1)
                alert = bind('alert_get', num, ptr)(session) if code < 0 else None
                return dict(client='GnuTLS', version=version, supported_groups=groups, handshake_code=code, alert=alert, group=group, application_checked=False, success=code == 0 and group == 'X25519')
        finally: bind('deinit', None, ptr)(session)
    finally: bind('certificate_free_credentials', None, ptr)(creds)


def qualify_trust(case):
    if case not in ('valid-chain', 'untrusted-root', 'missing-intermediate', 'wrong-host', 'gnutls-classical', 'gnutls-hybrid-only'):
        raise ValueError('unknown local lab case')
    binary = shutil.which('openssl')
    if not binary: raise RuntimeError('OpenSSL unavailable')
    env = dict(os.environ, LC_ALL='C', OPENSSL_CONF=os.devnull)
    def run(*args, **kw):
        return subprocess.run([binary,*args], env=env, capture_output=True, timeout=10, **kw)
    classical = case.startswith('gnutls-')
    algorithm = 'ED25519' if classical else 'ML-DSA-65'
    group = 'X25519' if case == 'gnutls-classical' else 'X25519MLKEM768'
    with tempfile.TemporaryDirectory(prefix='qptrust-') as tmp:
        def path(name): return str(Path(tmp)/name)
        root, inter, leaf, other = [path(x+'.pem') for x in ('root','inter','leaf','other')]
        def ca(name, cert):
            run('req','-x509','-newkey',algorithm,'-nodes','-keyout',path(name+'.key'),'-out',cert,'-subj','/CN='+name,'-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign',check=True)
        ca('root',root); ca('other',other)
        for name, issuer, parent, cert, extension in [('inter',root,'root',inter,'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n'),('leaf',inter,'inter',leaf,'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:qryptpath.local\n')]:
            run('req','-new','-newkey',algorithm,'-nodes','-keyout',path(name+'.key'),'-out',path(name+'.csr'),'-subj','/CN='+('qryptpath.local' if name=='leaf' else name),check=True)
            Path(path(name+'.ext')).write_text(extension)
            run('x509','-req','-in',path(name+'.csr'),'-CA',issuer,'-CAkey',path(parent+'.key'),'-set_serial','2' if name=='inter' else '3','-days','1','-extfile',path(name+'.ext'),'-out',cert,check=True)
        sock=path('tls.sock'); chain=[] if case=='missing-intermediate' else ['-cert_chain',inter]
        with subprocess.Popen([binary,'s_server','-unix',sock,'-cert',leaf,'-key',path('leaf.key'),*chain,'-tls1_3','-groups',group,'-www','-naccept','1'],env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL) as server:
            try:
                deadline=time.monotonic()+5
                while not Path(sock).is_socket():
                    if server.poll() is not None or time.monotonic()>=deadline: raise RuntimeError('local TLS server unavailable')
                    time.sleep(.02)
                if classical:
                    result=_gnutls_client(sock,root)
                else:
                    hostname='wrong.local' if case=='wrong-host' else 'qryptpath.local'
                    client=run('s_client','-unix',sock,'-tls1_3','-groups',group,'-CAfile',other if case=='untrusted-root' else root,'-no-CApath','-no-CAstore','-verify_return_error','-verify_hostname',hostname,'-brief','-ign_eof',input=b'GET / HTTP/1.0\r\n\r\n')
                    trace=client.stderr.decode(errors='replace')
                    http=client.stdout.startswith(b'HTTP/1.0 200 ok\r\n')
                    verified='Verification: OK' in trace and 'Verified peername: '+hostname in trace
                    negotiated='Negotiated TLS1.3 group: '+group in trace
                    sig='Signature type: mldsa65' in trace
                    result=dict(client='OpenSSL',exit=client.returncode,http=http,peer_verified=verified,group_verified=negotiated,signature_verified=sig,success=client.returncode==0 and http and verified and negotiated and sig,reason='hostname-mismatch' if 'hostname mismatch' in trace else 'issuer-unavailable' if 'unable to get local issuer certificate' in trace else None)
                server.wait(timeout=5)
            finally:
                if server.poll() is None: server.kill(); server.wait(timeout=5)
        return dict(result,case=case,server_group=group,server_signature=algorithm,transport='unix-domain-socket',production_ready=False)
