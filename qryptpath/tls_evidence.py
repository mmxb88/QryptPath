"""Offline adapter for normalized TLS 1.3 evidence; no network or attestation."""
import re

HYBRID = frozenset({'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'})
CLASSICAL = frozenset({'X25519', 'X448', 'secp256r1', 'secp384r1', 'secp521r1',
                       'ffdhe2048', 'ffdhe3072', 'ffdhe4096', 'ffdhe6144', 'ffdhe8192'})
CIPHERS = frozenset({'TLS_AES_128_GCM_SHA256', 'TLS_AES_256_GCM_SHA384',
                     'TLS_CHACHA20_POLY1305_SHA256', 'TLS_AES_128_CCM_SHA256',
                     'TLS_AES_128_CCM_8_SHA256'})
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}', re.ASCII)


def parse_tls(source: str, field: str, text: str) -> dict:
    """Accept normalized LF/CRLF-separated names, not raw OpenSSL syntax.

    Field is either group or cipher-suite. Negotiation is a single reported
    value, not proof of handshake success, identity, freshness or policy.
    """
    if source not in ('capability', 'configuration', 'negotiation'):
        raise ValueError('unknown source')
    if field not in ('group', 'cipher-suite'):
        raise ValueError('unknown field')
    if not isinstance(text, str) or not text.isascii() or len(text) > 16384:
        raise ValueError('invalid evidence input')
    if any(ord(c) < 32 and c not in '\r\n' for c in text) or '\x7f' in text:
        raise ValueError('control character')
    if '\r' in text.replace('\r\n', ''):
        raise ValueError('bare carriage return')
    names = text.splitlines()
    if not 1 <= len(names) <= 128 or any(not NAME.fullmatch(n) for n in names):
        raise ValueError('invalid algorithm list')
    if len(set(names)) != len(names) or (source == 'negotiation' and len(names) != 1):
        raise ValueError('ambiguous evidence')
    entries = []
    for name in names:
        category = 'unknown-review-required'
        if field == 'group':
            if name in HYBRID:
                category = 'hybrid-pqc-reported'
            elif name in CLASSICAL:
                category = 'classical-kex-reported'
        elif name in CIPHERS:
            category = 'symmetric-policy-review'
        entries.append({'algorithm': name, 'classification': category})
    return {'protocol': 'TLS1.3', 'protocol_provenance': 'caller-declared',
            'source': source, 'field': field, 'algorithms': entries,
            'provenance': 'caller-supplied-unverified', 'freshness': 'unknown',
            'assurance': 'none', 'authentication_assessed': False,
            'handshake_verified': False}
