"""Parse sanitized OpenSSH KEX evidence offline; never execute SSH."""
import re

HYBRID = frozenset({
    'mlkem768x25519-sha256', 'sntrup761x25519-sha512',
    'sntrup761x25519-sha512@openssh.com',
})
CLASSICAL = frozenset({
    'curve25519-sha256', 'curve25519-sha256@libssh.org',
    'ecdh-sha2-nistp256', 'ecdh-sha2-nistp384', 'ecdh-sha2-nistp521',
    'diffie-hellman-group14-sha256', 'diffie-hellman-group16-sha512',
    'diffie-hellman-group18-sha512', 'diffie-hellman-group-exchange-sha256',
    'diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1',
    'diffie-hellman-group-exchange-sha1',
})
NAME = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9._+@-]{0,127}', re.ASCII)


def parse_kex(source: str, text: str) -> dict:
    """Accept only extracted KEX data, not full logs/configs or credentials.

    Source is caller-declared; the parser cannot authenticate the observation.
    Configuration means effective expanded list, never raw config directives.
    Negotiation means one extracted debug line; no freshness is established.
    """
    if source not in ('capability', 'configuration', 'negotiation'):
        raise ValueError('unknown source')
    if not isinstance(text, str) or not text.isascii() or len(text) > 16384:
        raise ValueError('invalid evidence input')
    if any(ord(c) < 32 and c not in '\r\n' for c in text) or '\x7f' in text:
        raise ValueError('control character')
    if '\r' in text.replace('\r\n', ''):
        raise ValueError('bare carriage return')
    lines = text.splitlines()
    if source == 'capability':
        names = lines
    elif source == 'configuration' and len(lines) == 1 and lines[0].startswith('kexalgorithms '):
        names = lines[0][len('kexalgorithms '):].split(',')
    elif source == 'negotiation' and len(lines) == 1 and lines[0].startswith('debug1: kex: algorithm: '):
        names = [lines[0][len('debug1: kex: algorithm: '):]]
    else:
        raise ValueError('unexpected evidence format')
    if not 1 <= len(names) <= 128 or any(not NAME.fullmatch(n) for n in names):
        raise ValueError('invalid algorithm list')
    if len(set(names)) != len(names):
        raise ValueError('duplicate algorithm')
    entries = []
    for name in names:
        category = ('hybrid-pqc-reported' if name in HYBRID else
                    'classical-kex-reported' if name in CLASSICAL else
                    'unknown-review-required')
        entries.append({'algorithm': name, 'classification': category})
    return {'role': 'key-establishment', 'source': source, 'algorithms': entries,
            'provenance': 'caller-supplied-unverified', 'freshness': 'unknown',
            'assurance': 'none', 'authentication_assessed': False}
