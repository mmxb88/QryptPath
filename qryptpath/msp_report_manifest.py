"""Offline authenticated inventory report bundles (shared-key HMAC-SHA256).

Authentication means possession of a trusted report key, not independent
attestation, customer authorization, freshness, or a public-key signature.
The caller must supply trusted tenant, revision, source bytes and horizon.
This API generates the report itself; it never authenticates arbitrary
caller-provided report contents. The key must be dedicated to this purpose.
"""
import hashlib
import hmac
import json
from .core import identifier, integer
from .msp_pilot import assess, render_html, VERSION
from .msp_report_publish import MAX_REPORT_BYTES
from .__main__ import unique_pairs

DOMAIN=b'QryptPath authenticated inventory report v1\x00'
MAX_MANIFEST=8192


def _canonical(obj):
    return json.dumps(obj,ensure_ascii=True,sort_keys=True,separators=(',',':'),
                      allow_nan=False).encode('ascii')


def _key(key):
    if type(key) is not bytes or len(key)!=32:
        raise ValueError('dedicated 32-byte report key required')
    return key


def _material(raw, input_format, tenant, revision, horizon, output_format, language):
    identifier(tenant)
    integer(revision,1,1000)
    if output_format not in ('json','html') or language not in ('fr','en'):
        raise ValueError('invalid report format or language')
    report=assess(raw,input_format,horizon,tenant if input_format=='csv' else None)
    if report['analysis']['tenant']!=tenant:
        raise ValueError('inventory tenant mismatch')
    if output_format=='json':
        data=_canonical(report)+b'\n'
    else:
        data=render_html(report,language).encode('utf-8')
    if not 1<=len(data)<=MAX_REPORT_BYTES:
        raise ValueError('report size limit')
    metadata=dict(schema='qryptpath-report-manifest-v1',tenant=tenant,revision=revision,
                  engine_version=VERSION,input_format=input_format,
                  output_format=output_format,language=language,
                  horizon=report['analysis']['horizon_months'],
                  source_sha256=hashlib.sha256(raw).hexdigest(),
                  report_sha256=hashlib.sha256(data).hexdigest(),report_bytes=len(data),
                  evidence_verified=False,migration_authorized=False,
                  external_freshness_verified=False)
    return data,metadata


def create_bundle(raw, input_format, tenant, revision, horizon, output_format, language, key):
    key=_key(key)
    data,metadata=_material(raw,input_format,tenant,revision,horizon,output_format,language)
    mac=hmac.digest(key,DOMAIN+_canonical(metadata),'sha256').hex()
    return data,_canonical(dict(manifest=metadata,mac=mac))


def verify_bundle(data, envelope, raw, input_format, tenant, revision, horizon,
                  output_format, language, key):
    """Check exact authenticated bytes and recompute from trusted source."""
    key=_key(key)
    if (type(data) is not bytes or not 1<=len(data)<=MAX_REPORT_BYTES
            or type(envelope) is not bytes or not 1<=len(envelope)<=MAX_MANIFEST):
        raise ValueError('invalid report bundle size')
    try:
        obj=json.loads(envelope.decode('ascii'),object_pairs_hook=unique_pairs)
        if type(obj) is not dict or set(obj)!={'manifest','mac'} or _canonical(obj)!=envelope:
            raise ValueError('noncanonical report envelope')
        tag=obj['mac']
        if type(tag) is not str or len(tag)!=64 or not tag.isascii():
            raise ValueError('invalid report MAC')
        calculated=hmac.digest(key,DOMAIN+_canonical(obj['manifest']),'sha256').hex()
    except (UnicodeError,TypeError,RecursionError) as exc:
        raise ValueError('invalid report envelope') from exc
    if not hmac.compare_digest(calculated,tag):
        raise PermissionError('report authentication refused')
    expected,metadata=_material(raw,input_format,tenant,revision,horizon,output_format,language)
    if _canonical(metadata)!=_canonical(obj['manifest']) or not hmac.compare_digest(expected,data):
        raise PermissionError('report source or scope mismatch')
    return dict(authenticated=True,source_recomputed=True,tenant=tenant,revision=revision,
                evidence_verified=False,migration_authorized=False,
                external_freshness_verified=False)
