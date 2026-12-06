"""Turn one observed public-key certificate into a manually reviewed inventory draft.

Never infers application identity, role, duration, criticality, dependencies or trust.
The original inventory must match the authorized current revision byte for byte.
"""
import hashlib,json,re,stat
from pathlib import Path
from .core import identifier,integer
from .msp_pilot import read_inventory,assess
from .msp_certificate_review import review_queue
from .msp_client_import import prepare,MAX_IMPORT_BYTES

def compatible(algorithm,role):
    # Public-key metadata does not establish actual use. Require operator-supplied role.
    if role=='unknown':return 'UNKNOWN'
    if role=='signature':
        if algorithm=='EC':return 'ECDSA'
        if algorithm=='RSA-PSS':return 'RSA'
        if algorithm in ('RSA','Ed25519','Ed448','ML-DSA-44','ML-DSA-65','ML-DSA-87'):return algorithm.upper()
    if role=='key-establishment':
        if algorithm=='EC':return 'ECDH'
        if algorithm=='RSA':return 'RSA'
    raise ValueError('public-key metadata does not support the declared role')

def append_draft(observation,fingerprint,base,fmt,tenant,revision,horizon,source_sha256,*,asset_id,role,duration,criticality,confidentiality,dependencies,confirmed=False):
    if confirmed is not True:raise ValueError('explicit manual review required')
    identifier(tenant);identifier(asset_id);integer(revision,1,999)
    integer(duration,1,1200);integer(criticality,1,5)
    if confidentiality is not None:integer(confidentiality,0,1200)
    if role!='key-establishment' and confidentiality is not None:raise ValueError('confidentiality horizon not applicable')
    if type(dependencies) is not list:raise ValueError('explicit dependency list required')
    for d in dependencies:identifier(d)
    if type(source_sha256) is not str or not re.fullmatch('[0-9a-f]{64}',source_sha256):raise ValueError('invalid base identity')
    if type(base) is not bytes or not 1<=len(base)<=MAX_IMPORT_BYTES or hashlib.sha256(base).hexdigest()!=source_sha256:
        raise ValueError('base inventory must match current revision')
    report=assess(base,fmt,horizon,tenant if fmt=='csv' else None)
    if report['analysis']['tenant']!=tenant:raise ValueError('base tenant mismatch')
    q=review_queue(observation)
    matches=[r for r in q['rows'] if r['sha256']==fingerprint]
    if len(matches)!=1:raise ValueError('selected fingerprint unavailable')
    alg=compatible(matches[0]['algorithms'][0]['algorithm'],role)
    doc=read_inventory(base,fmt,tenant if fmt=='csv' else None)
    if any(r['id']==asset_id for r in doc['assets']):raise ValueError('existing asset refused')
    evidence='cert-'+fingerprint+'-key'
    doc['assets'].append(dict(id=asset_id,role=role,algorithm=alg,duration_months=duration,
        confidentiality_months=confidentiality,criticality=criticality,depends_on=dependencies,evidence=evidence))
    candidate=json.dumps(doc,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
    # Reuse bounded preview, dependency validation and compare-and-swap commit.
    return prepare(candidate,'json',tenant,revision,horizon)

def read_base(path):
    p=Path(path);s=p.lstat()
    if not p.is_absolute() or not stat.S_ISREG(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400 or not 1<=s.st_size<=MAX_IMPORT_BYTES:raise ValueError('bounded regular source required')
    with p.open('rb') as f:raw=f.read(MAX_IMPORT_BYTES+1)
    return raw,p.suffix.lower().lstrip('.')
