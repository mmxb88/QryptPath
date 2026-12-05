"""Offline DER public-key format smoke lab; no external dependencies."""
import json
import subprocess
import tempfile
from pathlib import Path

ALGORITHMS = {
    'ML-KEM-512': (4, 1, 800), 'ML-KEM-768': (4, 2, 1184),
    'ML-KEM-1024': (4, 3, 1568), 'ML-DSA-44': (3, 17, 1312),
    'ML-DSA-65': (3, 18, 1952), 'ML-DSA-87': (3, 19, 2592),
}


def tlv(tag, data):
    n = len(data)
    b = n.to_bytes((n.bit_length()+7)//8, 'big')
    return bytes([tag]) + (bytes([n]) if n < 128 else bytes([128+len(b)])+b) + data


def spki(algorithm, raw):
    family, index, length = ALGORITHMS[algorithm]
    if len(raw) != length:
        raise ValueError('public key length mismatch')
    oid = bytes.fromhex('60864801650304') + bytes([family, index])
    return tlv(48, tlv(48, tlv(6, oid)) + tlv(3, b'\0'+raw))


def parse_spki(algorithm, der):
    """Strict canonical envelope only; not a mathematical key validator."""
    length = ALGORITHMS[algorithm][2]
    if not isinstance(der, bytes) or len(der) < length:
        raise ValueError('invalid SPKI')
    raw = der[-length:]
    if der != spki(algorithm, raw):
        raise ValueError('noncanonical or wrong algorithm SPKI')
    return raw


def run():
    checks = []
    def check(name, ok):
        if not ok:
            raise RuntimeError(name)
        checks.append(name)
    def rejected(alg, der):
        try:
            parse_spki(alg, der)
        except ValueError:
            return True
        return False
    with tempfile.TemporaryDirectory(prefix='qryptpath-der-') as tmp:
        p = Path(tmp)
        def cmd(*args):
            return subprocess.run(['openssl', *args], cwd=p, check=True,
                                  capture_output=True, timeout=10).stdout
        provider = cmd('version').decode().strip()
        for alg, (family, index, length) in ALGORITHMS.items():
            cmd('genpkey','-algorithm',alg,'-out','key.pem')
            cmd('pkey','-in','key.pem','-pubout','-outform','DER','-out','pub.der')
            der = (p/'pub.der').read_bytes()
            raw = parse_spki(alg, der)
            check(alg+':canonical', len(raw)==length and spki(alg,raw)==der)
            (p/'rebuilt.der').write_bytes(spki(alg,raw))
            cmd('pkey','-pubin','-inform','DER','-in','rebuilt.der','-pubout','-outform','DER','-out','roundtrip.der')
            check(alg+':provider-roundtrip', (p/'roundtrip.der').read_bytes()==der)
            other = next(a for a in ALGORITHMS if a != alg)
            check(alg+':wrong-algorithm', rejected(other,der))
            check(alg+':truncation', rejected(alg,der[:-1]))
            check(alg+':trailing-bytes', rejected(alg,der+b'\0'))
            oid = tlv(6, bytes.fromhex('60864801650304')+bytes([family,index]))
            check(alg+':unexpected-parameters', rejected(alg,tlv(48,tlv(48,oid+b'\x05\x00')+tlv(3,b'\0'+raw))))
            check(alg+':unused-bits', rejected(alg,tlv(48,tlv(48,oid)+tlv(3,b'\x01'+raw))))
    return dict(provider=provider, checks=checks, passed=len(checks),
                independent_crypto_verified=False, migration_ready=False,
                assurance='canonical-public-key-envelope-only')


if __name__ == '__main__':
    print(json.dumps(run(), indent=2))
