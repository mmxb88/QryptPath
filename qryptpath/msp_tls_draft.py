"""Manually reviewed TLS-to-inventory draft; no network, RPC or persistence."""
import hashlib,json,re
from .core import identifier,integer
from .msp_pilot import assess,read_inventory
from .msp_client_import import prepare,MAX_IMPORT_BYTES
from .msp_tls_discovery import validate_endpoint
from .tls_evidence import CLASSICAL,HYBRID,NAME

def append_tls_draft(observation,base,fmt,tenant,revision,horizon,source_sha256,*,
                     asset_id,duration,criticality,confidentiality,dependencies,confirmed=False):
    if confirmed is not True:raise ValueError('explicit manual review required')
    identifier(tenant);identifier(asset_id);integer(revision,1,999)
    integer(duration,1,1200);integer(criticality,1,5)
    if confidentiality is not None:integer(confidentiality,0,1200)
    if type(dependencies) is not list:raise ValueError('explicit dependencies required')
    for dep in dependencies:identifier(dep)
    if type(base) is not bytes or not 1<=len(base)<=MAX_IMPORT_BYTES or hashlib.sha256(base).hexdigest()!=source_sha256:
        raise ValueError('base inventory must match current revision')
    if fmt not in ('json','csv'):raise ValueError('unsupported inventory format')
    current=assess(base,fmt,horizon,tenant if fmt=='csv' else None)
    if current['analysis']['tenant']!=tenant:raise ValueError('base tenant mismatch')
    if type(observation) is not dict or observation.get('schema')!='qryptpath-msp-tls-observation-1':
        raise ValueError('unsupported observation')
    if observation.get('handshake_completed') is not True or observation.get('certificate_hostname_verified') is not True or observation.get('pqc_status')!='unknown' or observation.get('migration_authorized') is not False:
        raise ValueError('incomplete or inconsistent observation')
    host,port=validate_endpoint(observation.get('host'),observation.get('port'))
    if (host,port)!=(observation['host'],observation['port']):raise ValueError('noncanonical endpoint')
    fingerprint=observation.get('certificate_sha256')
    if type(fingerprint) is not str or not re.fullmatch('[0-9a-f]{64}',fingerprint):raise ValueError('invalid fingerprint')
    version=observation.get('protocol');group=observation.get('negotiated_key_exchange')
    category=observation.get('key_exchange_classification')
    if version not in ('TLSv1.2','TLSv1.3') or type(group) is not str or not NAME.fullmatch(group):raise ValueError('invalid TLS metadata')
    expected='unknown'
    if version=='TLSv1.3':
        if group in CLASSICAL:expected='classical-group-observed'
        elif group in HYBRID:expected='hybrid-pqc-group-observed'
    if category!=expected:raise ValueError('inconsistent group classification')
    # Preserve exact known hybrid identifiers; current planner deliberately
    # classifies them as unknown/review required, not pure ML-KEM.
    if expected=='classical-group-observed':
        algorithm=group if group in ('X25519','X448') else 'DH' if group.startswith('ffdhe') else 'ECDH'
    elif expected=='hybrid-pqc-group-observed':algorithm=group.upper()
    else:algorithm='UNKNOWN'
    doc=read_inventory(base,fmt,tenant if fmt=='csv' else None)
    if any(row['id']==asset_id for row in doc['assets']):raise ValueError('existing asset refused')
    # Reference binds the supplied observation; it is not a signed attestation.
    # No hostname or raw certificate is embedded in the inventory.
    evidence_bytes=json.dumps(observation,sort_keys=True,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
    if len(evidence_bytes)>16384:raise ValueError('observation too large')
    evidence='tls-'+hashlib.sha256(evidence_bytes).hexdigest()+'-kex'
    doc['assets'].append(dict(id=asset_id,role='key-establishment',algorithm=algorithm,
        duration_months=duration,confidentiality_months=confidentiality,criticality=criticality,
        depends_on=dependencies,evidence=evidence))
    candidate=json.dumps(doc,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
    return prepare(candidate,'json',tenant,revision,horizon)
