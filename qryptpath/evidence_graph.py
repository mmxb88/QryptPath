"""Offline typed graph of reported SSH, TLS and X.509 evidence; no trust inference."""
import json
from .evidence import envelope
from .ssh_evidence import parse_kex
from .tls_evidence import parse_tls
from .cert_evidence import parse_certificate_metadata

LIMIT = 1024


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def replay(o):
    """Reconstruct supported adapter output; reject arbitrary classifications."""
    if not isinstance(o, dict) or not isinstance(o.get('algorithms'), list):
        raise ValueError('invalid observation')
    rows = o['algorithms']
    if not 1 <= len(rows) <= 128 or any(not isinstance(r, dict) for r in rows):
        raise ValueError('invalid algorithm rows')
    source = o.get('source')
    if o.get('protocol') == 'X.509':
        if len(rows) != 2:
            raise ValueError('invalid certificate rows')
        clean = parse_certificate_metadata({'public_key_oid': rows[0].get('oid'), 'signature_oid': rows[1].get('oid')})
        slots = [('X.509', r['field'], source, (r['oid'],)) for r in clean['algorithms']]
    else:
        names = [r.get('algorithm') for r in rows]
        if any(not isinstance(n, str) or len(n) > 128 or '\n' in n or '\r' in n for n in names):
            raise ValueError('invalid algorithm name')
        if o.get('protocol') == 'TLS1.3':
            clean = parse_tls(source, o.get('field'), '\n'.join(names))
            slots = [('TLS1.3', clean['field'], source, tuple(names))]
        elif 'protocol' not in o:
            if source == 'capability':
                raw = '\n'.join(names)
            elif source == 'configuration':
                raw = 'kexalgorithms ' + ','.join(names)
            elif source == 'negotiation' and len(names) == 1:
                raw = 'debug1: kex: algorithm: ' + names[0]
            else:
                raise ValueError('invalid SSH source')
            clean = parse_kex(source, raw)
            slots = [('SSH', 'key-establishment', source, tuple(names))]
        else:
            raise ValueError('unsupported adapter')
    if canonical(clean) != canonical(o):
        raise ValueError('observation differs from adapter output')
    return slots


def build_graph(tenant, records):
    """One tenant label per batch, not an access-control boundary."""
    if not isinstance(records, list) or len(records) > LIMIT:
        raise ValueError('invalid batch size')
    # Validate tenant even for empty batches, using an empty unverified observation.
    envelope(tenant, 'validation', {'provenance': 'caller-supplied-unverified', 'assurance': 'none'})
    nodes, slots = {}, {}
    for record in records:
        if not isinstance(record, dict) or set(record) != {'payload', 'sha256'}:
            raise ValueError('invalid record')
        p = record['payload']
        if not isinstance(p, dict) or p.get('tenant') != tenant:
            raise ValueError('tenant mismatch')
        if set(p) != {'schema', 'tenant', 'asset', 'observed_at_claimed', 'freshness', 'assurance', 'provenance', 'observation'}:
            raise ValueError('invalid payload fields')
        claims = replay(p['observation'])
        expected = envelope(tenant, p['asset'], p['observation'], p['observed_at_claimed'])
        if canonical(expected) != canonical(record):
            raise ValueError('envelope mismatch')
        digest = expected['sha256']
        if digest in nodes:
            continue
        nodes[digest] = expected
        for protocol, field, source, values in claims:
            key = (p['asset'], protocol, field, source)
            slots.setdefault(key, {}).setdefault(values, []).append(digest)
    groups = []
    for key, variants in sorted(slots.items()):
        groups.append(dict(zip(('asset', 'protocol', 'field', 'source'), key),
                           state='multiple-reported-values' if len(variants) > 1 else 'single-reported-value',
                           variants=[{'values': list(v), 'evidence': sorted(ids)} for v, ids in sorted(variants.items())]))
    return {'tenant': tenant, 'records': [nodes[k] for k in sorted(nodes)], 'groups': groups,
            'coverage': 'unknown', 'assurance': 'none', 'migration_ready': False}
