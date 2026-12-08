"""Deterministic dependency-aware migration planning over explicit inventory.
No discovery, network, cryptography, production writes or automatic remediation.
"""
from dataclasses import dataclass
import heapq
import re

# Deliberately finite vocabulary; unknown never implies safe.
CLASSICAL = {'key-establishment': {'RSA','DH','ECDH','X25519','X448'},
             'signature': {'RSA','DSA','ECDSA','ED25519','ED448'}}
PQC = {'key-establishment': {'ML-KEM-512','ML-KEM-768','ML-KEM-1024'},
       'signature': {'ML-DSA-44','ML-DSA-65','ML-DSA-87',
                     'SLH-DSA-SHA2-128S','SLH-DSA-SHA2-128F','SLH-DSA-SHA2-192S','SLH-DSA-SHA2-192F','SLH-DSA-SHA2-256S','SLH-DSA-SHA2-256F',
                     'SLH-DSA-SHAKE-128S','SLH-DSA-SHAKE-128F','SLH-DSA-SHAKE-192S','SLH-DSA-SHAKE-192F','SLH-DSA-SHAKE-256S','SLH-DSA-SHAKE-256F'}}
ID = re.compile(r'[A-Za-z0-9_.-]{1,100}\Z')
# Bound aggregate references for the direct Python API, independently of CLI bytes.
MAX_ASSETS = 10000
MAX_DEPENDENCY_REFERENCES = 100000

@dataclass(frozen=True)
class Asset:
    id: str
    role: str
    algorithm: str
    duration_months: int
    confidentiality_months: int | None
    criticality: int
    depends_on: tuple[str, ...]
    evidence: str
    # evidence is a supplied reference, not verified attestation

def integer(x, low, high):
    if type(x) is not int or not low <= x <= high:
        raise ValueError(f'expected integer in [{low}, {high}]')
    return x

def identifier(x):
    if not isinstance(x, str) or not ID.fullmatch(x):
        raise ValueError('invalid identifier')
    return x

def parse(doc):
    if not isinstance(doc, dict) or set(doc) != {'tenant','assets'}:
        raise ValueError('expected tenant and assets')
    tenant = identifier(doc['tenant'])
    if not isinstance(doc['assets'], list) or len(doc['assets']) > MAX_ASSETS:
        raise ValueError('invalid inventory size')
    assets = {}
    dependency_references = 0
    required = {'id','role','algorithm','duration_months','confidentiality_months','criticality','depends_on','evidence'}
    for row in doc['assets']:
        if not isinstance(row, dict) or set(row) != required:
            raise ValueError('invalid asset fields')
        key = identifier(row['id'])
        if key in assets: raise ValueError('duplicate asset')
        role = row['role']
        if role not in ('key-establishment','signature','symmetric','unknown'):
            raise ValueError('invalid role')
        alg = identifier(row['algorithm']).upper()
        ev = identifier(row['evidence'])
        if not isinstance(row['depends_on'], list): raise ValueError('invalid dependencies')
        dependency_references += len(row['depends_on'])
        if dependency_references > MAX_DEPENDENCY_REFERENCES:
            raise ValueError('dependency reference limit')
        deps = tuple(sorted(identifier(x) for x in row['depends_on']))
        if len(set(deps)) != len(deps): raise ValueError('duplicate dependency')
        c = row['confidentiality_months']
        if c is not None: integer(c,0,1200)
        assets[key] = Asset(key,role,alg,integer(row['duration_months'],0,1200),c,integer(row['criticality'],1,5),deps,ev)
    for a in assets.values():
        if any(d not in assets for d in a.depends_on): raise ValueError('missing dependency')
    return tenant, assets

def classify(a):
    if a.algorithm in CLASSICAL.get(a.role,set()): return 'quantum-vulnerable'
    if a.algorithm in PQC.get(a.role,set()): return 'pqc-algorithm-reported'
    if a.role == 'symmetric' and a.algorithm in {'AES-128','AES-192','AES-256'}: return 'symmetric-policy-review'
    return 'unknown-review-required'

def plan(doc, horizon_months):
    tenant, assets = parse(doc)
    if not isinstance(horizon_months, (tuple,list)) or len(horizon_months) != 2:
        raise ValueError('expected horizon interval')
    lo,hi = (integer(x,1,1200) for x in horizon_months)
    if lo > hi: raise ValueError('invalid horizon order')
    children = {k:[] for k in assets}; remaining = {}
    for k,a in assets.items():
        remaining[k] = len(a.depends_on)
        for d in a.depends_on: children[d].append(k)
    ready = [k for k in assets if remaining[k]==0]; heapq.heapify(ready)
    finish = {}; order=[]
    while ready:
        k=heapq.heappop(ready); a=assets[k]
        start=max((finish[d] for d in a.depends_on),default=0)
        finish[k]=start+a.duration_months; order.append(k)
        for child in children[k]:
            remaining[child]-=1
            if remaining[child]==0: heapq.heappush(ready,child)
    if len(order)!=len(assets): raise ValueError('cyclic dependency; manual review required')
    # Critical-path lower bound assumes unlimited parallel resources.
    # Risk interval is scenario-based, not a probability or CRQC forecast.
    rows=[]
    for k in order:
        a=assets[k]; state=classify(a); interval=None
        if state=='quantum-vulnerable' and a.role=='key-establishment' and a.confidentiality_months is not None:
            interval=[a.confidentiality_months+finish[k]-hi,a.confidentiality_months+finish[k]-lo]
            urgency=('all-scenarios-positive' if interval[0]>0 else 'some-scenarios-positive' if interval[1]>0 else 'no-positive-margin-in-scenarios')
        elif state=='quantum-vulnerable': urgency='manual-priority-review'
        elif state=='unknown-review-required': urgency='unknown-not-safe'
        else: urgency='policy-and-implementation-review'
        rows.append({'id':k,'classification':state,'urgency':urgency,'margin_months':interval,'earliest_finish_months':finish[k],'criticality':a.criticality,'evidence':a.evidence,'depends_on':list(a.depends_on)})
    return {'tenant':tenant,'horizon_months':list(horizon_months),'schedule':'dependency-only lower bound; not a deployment plan','assurance':'unverified supplied inventory; no compliance conclusion','assets':rows}
