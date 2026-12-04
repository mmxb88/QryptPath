"""Validate one aggregate store report; no Windows API calls or file I/O."""
from .cert_evidence import parse_certificate_metadata

LIMIT = 4096


def parse_store(report):
    if not isinstance(report, dict) or set(report) != {'schema', 'location', 'store', 'total', 'rows'}:
        raise ValueError('unexpected report fields')
    if report['schema'] != 'qryptpath-windows-store-1' or report['location'] not in ('CurrentUser', 'LocalMachine') or report['store'] not in ('My', 'CA', 'Root'):
        raise ValueError('unsupported scope or schema')
    total = report['total']
    rows = report['rows']
    if type(total) is not int or not 0 <= total <= LIMIT or not isinstance(rows, list) or len(rows) > total:
        raise ValueError('invalid report size')
    seen = set()
    result = []
    counted = 0
    for row in rows:
        if not isinstance(row, dict) or set(row) != {'public_key_oid', 'signature_oid', 'count'}:
            raise ValueError('unexpected row fields')
        n = row['count']
        if type(n) is not int or not 1 <= n <= total:
            raise ValueError('invalid count')
        metadata = {k: row[k] for k in ('public_key_oid', 'signature_oid')}
        classified = parse_certificate_metadata(metadata)
        pair = (metadata['public_key_oid'], metadata['signature_oid'])
        if pair in seen:
            raise ValueError('duplicate pair')
        seen.add(pair)
        counted += n
        if counted > total:
            raise ValueError('inconsistent total')
        result.append(dict(metadata, count=n, classification=classified['algorithms']))
    if counted != total:
        raise ValueError('inconsistent total')
    result.sort(key=lambda x: (x['public_key_oid'], x['signature_oid']))
    return {'location': report['location'], 'store': report['store'], 'total': total,
            'rows': result, 'provenance': 'caller-supplied-unverified',
            'freshness': 'unknown', 'assurance': 'none', 'coverage': 'unknown',
            'chain_verified': False}
