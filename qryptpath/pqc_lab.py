"""Opt-in local OpenSSL TLS qualification, not a production attestation."""
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

GROUPS = ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024')


def qualify_tls(group, *, client_group=None, hostname='qryptpath.local'):
    if group not in GROUPS or (client_group is not None and client_group not in GROUPS + ('X25519',)):
        raise ValueError('unsupported lab group')
    if hostname not in ('qryptpath.local', 'wrong.local'):
        raise ValueError('unsupported lab hostname')
    binary = shutil.which('openssl')
    if binary is None: raise RuntimeError('OpenSSL unavailable')
    env = dict(os.environ, LC_ALL='C', OPENSSL_CONF=os.devnull)
    def command(args, **kw):
        return subprocess.run([binary, *args], env=env, capture_output=True, timeout=10, **kw)
    version = command(['version'], check=True).stdout.decode().strip()
    with tempfile.TemporaryDirectory(prefix='qpqc-') as tmp:
        sock = str(Path(tmp) / 'tls.sock')
        key = str(Path(tmp) / 'key.pem'); cert = str(Path(tmp) / 'cert.pem')
        command(['req','-x509','-newkey','ML-DSA-65','-keyout',key,'-out',cert,'-nodes','-subj','/CN=qryptpath.local','-days','1','-addext','subjectAltName=DNS:qryptpath.local'], check=True)
        with subprocess.Popen([binary,'s_server','-unix',sock,'-cert',cert,'-key',key,'-tls1_3','-groups',group,'-www','-naccept','1'], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as server:
            try:
                deadline = time.monotonic() + 5
                while not Path(sock).is_socket():
                    if server.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError('local TLS server unavailable')
                    time.sleep(.02)
                client = command(['s_client','-unix',sock,'-tls1_3','-groups',client_group or group,'-CAfile',cert,'-verify_return_error','-verify_hostname',hostname,'-brief','-ign_eof'], input=b'GET / HTTP/1.0\r\n\r\n')
                server.wait(timeout=5)
            finally:
                if server.poll() is None:
                    server.kill(); server.wait(timeout=5)
        lines = client.stderr.decode(errors='replace').splitlines()
        def field(prefix):
            values = [x[len(prefix):].strip() for x in lines if x.startswith(prefix)]
            return values[0] if len(values) == 1 else None
        negotiated = field('Negotiated TLS1.3 group:')
        protocol = field('Protocol version:')
        signature = field('Signature type:')
        verified = field('Verification:') == 'OK' and field('Verified peername:') == hostname
        http = client.stdout.startswith(b'HTTP/1.0 200 ok\r\n')
        success = client.returncode == 0 and server.returncode == 0 and protocol == 'TLSv1.3' and negotiated == group and signature == 'mldsa65' and verified and http
        return dict(openssl=version, requested_group=group, client_group=client_group or group, hostname=hostname, negotiated_group=negotiated, protocol=protocol, signature=signature, peer_verified=verified, application_response=http, client_exit=client.returncode, server_exit=server.returncode, success=success, refusal_reason=('hostname-mismatch' if any('hostname mismatch' in x for x in lines) else 'handshake-failure' if any('handshake failure' in x for x in lines) else None), transport='unix-domain-socket', production_ready=False)
