"""Offline, single-provider PQC smoke lab; no production keys or network."""
import json
import os
from pathlib import Path
import subprocess
import tempfile


def run_lab():
    checks = []
    with tempfile.TemporaryDirectory(prefix='qryptpath-pqc-') as tmp:
        root = Path(tmp)
        def cmd(*args, negative=False):
            p = subprocess.run(['openssl', *args], cwd=root, capture_output=True,
                               timeout=10, check=False)
            if p.returncode != (1 if negative else 0):
                raise RuntimeError(f'OpenSSL unexpected exit {p.returncode}: {args[0]}')
            return p.stdout.decode('utf-8', errors='replace').strip()
        def check(name, condition):
            if not condition:
                raise RuntimeError(name)
            checks.append(name)
        version = cmd('version')
        for alg, size in [('ML-KEM-512', 768), ('ML-KEM-768', 1088), ('ML-KEM-1024', 1568)]:
            cmd('genpkey', '-algorithm', alg, '-out', 'key.pem')
            cmd('pkey', '-in', 'key.pem', '-pubout', '-out', 'pub.pem')
            cmd('pkeyutl', '-encap', '-pubin', '-inkey', 'pub.pem', '-out', 'ct', '-secret', 'ss')
            cmd('pkeyutl', '-decap', '-inkey', 'key.pem', '-in', 'ct', '-secret', 'ss2')
            ct, ss = (root/'ct').read_bytes(), (root/'ss').read_bytes()
            check(alg + ':roundtrip', len(ss) == 32 and ss == (root/'ss2').read_bytes())
            check(alg + ':ciphertext-size', len(ct) == size)
            (root/'ct').write_bytes(bytes([ct[0] ^ 1]) + ct[1:])
            cmd('pkeyutl', '-decap', '-inkey', 'key.pem', '-in', 'ct', '-secret', 'ss2')
            check(alg + ':implicit-rejection', len((root/'ss2').read_bytes()) == 32 and ss != (root/'ss2').read_bytes())
        for alg, size in [('ML-DSA-44', 2420), ('ML-DSA-65', 3309), ('ML-DSA-87', 4627)]:
            cmd('genpkey', '-algorithm', alg, '-out', 'key.pem')
            cmd('pkey', '-in', 'key.pem', '-pubout', '-out', 'pub.pem')
            (root/'msg').write_bytes(b'QryptPath isolated smoke test')
            cmd('pkeyutl', '-sign', '-rawin', '-inkey', 'key.pem', '-in', 'msg', '-out', 'sig')
            verify = ('pkeyutl', '-verify', '-rawin', '-pubin', '-inkey', 'pub.pem', '-in', 'msg', '-sigfile', 'sig')
            cmd(*verify)
            sig = (root/'sig').read_bytes()
            check(alg + ':signature-size-and-verify', len(sig) == size)
            (root/'msg').write_bytes(b'QryptPath changed smoke test')
            cmd(*verify, negative=True)
            check(alg + ':modified-message-rejected', True)
            (root/'msg').write_bytes(b'QryptPath isolated smoke test')
            (root/'sig').write_bytes(bytes([sig[0] ^ 1]) + sig[1:])
            cmd(*verify, negative=True)
            check(alg + ':modified-signature-rejected', True)
    return dict(provider=version, checks=checks, passed=len(checks),
                cross_provider_verified=False, migration_ready=False,
                assurance='single-provider-offline-smoke-only')


if __name__ == '__main__':
    os.umask(0o077)
    print(json.dumps(run_lab(), indent=2))
