"""Review queue from reported individual certificate metadata; never infer asset usage.

Fingerprints can correlate public certificates. Treat the queue as confidential.
No identities, certificate bytes, private keys, network calls or migration writes.
"""
import hashlib,json,re
from .__main__ import unique_pairs
from .cert_evidence import parse_certificate_metadata

MAX_BYTES=2_000_000
LIMIT=4096

def review_queue(raw):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_BYTES:raise ValueError('invalid discovery size')
    encoding='utf-16' if raw.startswith((b'\xff\xfe',b'\xfe\xff')) else 'utf-8-sig'
    d=json.loads(raw.decode(encoding),object_pairs_hook=unique_pairs)
    if type(d) is not dict or set(d)!= {'schema','location','store','total','rows'}:raise ValueError('invalid discovery fields')
    if d['schema']!='qryptpath-windows-certificates-2' or d['location'] not in ('CurrentUser','LocalMachine') or d['store'] not in ('My','CA','Root'):raise ValueError('unsupported scope')
    if type(d['total']) is not int or not 0<=d['total']<=LIMIT or type(d['rows']) is not list or len(d['rows'])!=d['total']:raise ValueError('invalid count')
    rows={}
    for r in d['rows']:
        if type(r) is not dict or set(r)!= {'sha256','public_key_oid','signature_oid'}:raise ValueError('invalid certificate row')
        h=r['sha256']
        if type(h) is not str or not re.fullmatch('[0-9a-f]{64}',h) or h in rows:raise ValueError('invalid fingerprint')
        meta=parse_certificate_metadata({k:r[k] for k in ('public_key_oid','signature_oid')})
        rows[h]=dict(sha256=h,algorithms=meta['algorithms'],review_required=True,
                     usage=None,owner=None,duration_months=None,criticality=None)
    return dict(schema='qryptpath-certificate-review-1',location=d['location'],store=d['store'],
                total=d['total'],rows=[rows[k] for k in sorted(rows)],
                source_sha256=hashlib.sha256(raw).hexdigest(),coverage='unknown',
                evidence_verified=False,chain_verified=False,migration_authorized=False,
                limitation='Reported certificate metadata only; distinct fingerprints are not distinct application assets. No usage, trust or migration schedule inferred.')

def compare_queues(before,after):
    # Accept raw snapshots, validate both independently and compare same scope only.
    a,b=review_queue(before),review_queue(after)
    if (a['location'],a['store'])!=(b['location'],b['store']):raise ValueError('scope mismatch')
    old={x['sha256']:x for x in a['rows']};new={x['sha256']:x for x in b['rows']}
    common=old.keys()&new.keys()
    if any(old[k]!=new[k] for k in common):raise ValueError('inconsistent metadata for same fingerprint')
    return dict(added=sorted(new.keys()-old.keys()),removed=sorted(old.keys()-new.keys()),
                retained=len(common),evidence_verified=False,migration_authorized=False,
                limitation='Snapshot differences only; removal does not establish remediation or expiry.')
