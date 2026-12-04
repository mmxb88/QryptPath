"""Offline X.509 algorithm metadata adapter; no certificate or key parsing."""
import re

OID = re.compile(r'(?:0|1|2)(?:\.(?:0|[1-9][0-9]*)){1,31}', re.ASCII)
PQC = {f'2.16.840.1.101.3.4.3.{n}': f'ML-DSA-{size}'
       for n, size in ((17, 44), (18, 65), (19, 87))}
KEY = {'1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.10': 'RSA-PSS',
       '1.2.840.10045.2.1': 'EC', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448'}
SIG = {'1.2.840.113549.1.1.10': 'RSA-PSS',
       '1.2.840.113549.1.1.11': 'RSA-SHA256', '1.2.840.113549.1.1.12': 'RSA-SHA384',
       '1.2.840.113549.1.1.13': 'RSA-SHA512', '1.2.840.10045.4.3.2': 'ECDSA-SHA256',
       '1.2.840.10045.4.3.3': 'ECDSA-SHA384', '1.2.840.10045.4.3.4': 'ECDSA-SHA512',
       '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448'}


def classify_oid(oid, field):
    if not isinstance(oid, str) or len(oid) > 128 or not OID.fullmatch(oid):
        raise ValueError('invalid OID')
    arcs = oid.split('.')
    if arcs[0] in ('0', '1') and int(arcs[1]) > 39:
        raise ValueError('invalid second arc')
    if field not in ('public-key', 'certificate-signature'):
        raise ValueError('invalid field')
    if oid in PQC:
        name, state = PQC[oid], 'pqc-algorithm-reported'
    else:
        name = (KEY if field == 'public-key' else SIG).get(oid)
        state = 'quantum-vulnerable-algorithm-reported' if name else 'unknown-review-required'
    return {'field': field, 'oid': oid, 'algorithm': name, 'classification': state}


def parse_certificate_metadata(row):
    if not isinstance(row, dict) or set(row) != {'public_key_oid', 'signature_oid'}:
        raise ValueError('expected only two OID fields')
    return {'protocol': 'X.509', 'source': 'certificate-metadata',
            'algorithms': [classify_oid(row['public_key_oid'], 'public-key'),
                           classify_oid(row['signature_oid'], 'certificate-signature')],
            'provenance': 'caller-supplied-unverified', 'freshness': 'unknown',
            'assurance': 'none', 'chain_verified': False, 'parameters_verified': False}
