"""Independent NSS/OpenSSL TLS lab; fixed loopback only, ephemeral test PKI."""
import ctypes
import os
import re
import select
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

CASES = ('hybrid', 'classical', 'no-fallback', 'untrusted-root', 'wrong-identity')


def hello_groups(trace):
    """Extract key-share group IDs only from decoded hello messages."""
    groups = {'client': [], 'server': []}
    hello = None; key_share = False
    for raw in trace.splitlines():
        line = raw.strip()
        if line.startswith(('Sent Record', 'Received Record')):
            hello = None; key_share = False
        elif re.fullmatch(r'(Client|Server)Hello, Length=\d+', line):
            hello = line.split('Hello,')[0].lower(); key_share = False
        elif line.startswith('extension_type='):
            key_share = line.startswith('extension_type=key_share(51),')
        elif hello and key_share:
            match = re.fullmatch(r'NamedGroup: [\w-]+ \((\d+)\)', line)
            if match:
                groups[hello].append(int(match.group(1)))
    return groups


def qualify_nss(case):
    if case not in CASES:
        raise ValueError('unknown NSS lab case')
    binaries = {k: shutil.which(k) for k in ('openssl', 'certutil', 'tstclnt')}
    if not all(binaries.values()):
        raise RuntimeError('NSS tools and OpenSSL required')
    lib = ctypes.CDLL('libnss3.so')
    lib.NSS_GetVersion.restype = ctypes.c_char_p
    version = lib.NSS_GetVersion().decode()
    env = dict(os.environ, LC_ALL='C', OPENSSL_CONF=os.devnull)
    with tempfile.TemporaryDirectory(prefix='qpnss-') as tmp:
        d = Path(tmp); (d/'db').mkdir(); db = 'sql:' + str(d/'db')
        def run(tool, *args, **kw):
            return subprocess.run([binaries[tool], *args], cwd=d, env=env, capture_output=True, timeout=10, **kw)
        openssl = run('openssl','version',check=True).stdout.decode().strip()
        run('openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','ca.key','-out','ca.pem','-subj','/CN=QryptPath lab CA','-days','1','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign',check=True)
        ip = '127.0.0.2' if case == 'wrong-identity' else '127.0.0.1'
        run('openssl','req','-new','-newkey','ec','-pkeyopt','ec_paramgen_curve:P-256','-nodes','-keyout','leaf.key','-out','leaf.csr','-subj','/CN='+ip,check=True)
        (d/'ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:'+ip+'\n')
        run('openssl','x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-set_serial','2','-days','1','-extfile','ext','-out','leaf.pem',check=True)
        run('certutil','-N','-d',db,'--empty-password',check=True)
        if case != 'untrusted-root':
            run('certutil','-A','-d',db,'-n','lab-ca','-t','C,,','-i','ca.pem',check=True)
        (d/'request').write_bytes(b'GET / HTTP/1.0\r\n\r\n')
        server_group = 'X25519' if case == 'classical' else 'X25519MLKEM768'
        client_group = 'x25519' if case in ('classical','no-fallback') else 'mlkem768x25519'
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1',0)); port = reservation.getsockname()[1]
        with subprocess.Popen([binaries['openssl'],'s_server','-accept','127.0.0.1:'+str(port),'-cert','leaf.pem','-key','leaf.key','-tls1_3','-groups',server_group,'-www','-trace','-msgfile','trace.txt','-naccept','1'],cwd=d,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as server:
            try:
                deadline = time.monotonic()+5; ready = b''
                while b'ACCEPT\n' not in ready:
                    remaining = deadline-time.monotonic()
                    if remaining <= 0 or server.poll() is not None or not select.select([server.stdout],[],[],remaining)[0]:
                        raise RuntimeError('loopback TLS server unavailable')
                    chunk = os.read(server.stdout.fileno(),4096)
                    if not chunk or len(ready)+len(chunk)>65536:
                        raise RuntimeError('invalid server readiness output')
                    ready += chunk
                client = run('tstclnt','-h','127.0.0.1','-p',str(port),'-d',db,'-V','tls1.3:tls1.3','-I',client_group,'-A','request','-v','-f',stdin=subprocess.DEVNULL)
                _, serr = server.communicate(timeout=5)
            finally:
                if server.poll() is None: server.kill(); server.wait(timeout=5)
        groups = hello_groups((d/"trace.txt").read_text())
        trace = client.stderr.decode(errors='replace')
        body = client.stdout.decode(errors='replace')
        shared = [line.strip() for line in body.splitlines() if line.startswith('Shared groups:')]
        http = client.stdout.startswith(b'HTTP/1.0 200 ok\r\n')
        tls = 'SSL version 3.4 using' in trace
        reason = next((x.strip() for x in trace.splitlines() if 'SSL_ERROR_' in x or 'SEC_ERROR_' in x),None)
        expected = 29 if case == 'classical' else 4588
        group_checked = groups['client'] == [expected] and groups['server'] == [expected] and shared == ['Shared groups: '+('x25519' if expected == 29 else 'X25519MLKEM768')]
        return dict(case=case,nss=version,openssl=openssl,client_group=client_group,server_group=server_group,hello_groups=groups,shared_groups=shared,group_checked=group_checked,tls13=tls,http=http,client_exit=client.returncode,server_exit=server.returncode,refusal=reason,server_error=serr.decode(errors='replace'),success=client.returncode==0 and server.returncode==0 and tls and http and group_checked,certificate_algorithm='ECDSA-P256',transport='IPv4-loopback',production_ready=False)
