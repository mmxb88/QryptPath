import argparse, hashlib, json, os, re, ssl, subprocess, tempfile, time
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from qryptpath.offline_observation_register import ObservationRegister, encode
from qryptpath.offline_public_certificates import collect_file
from qryptpath.offline_crypto_components import python_inventory
from qryptpath.offline_process_mappings import collect
from qryptpath.offline_cbom import export_cbom
from qryptpath.offline_planner import PlanningSession
from qryptpath.tls_openssl_loopback_04 import observe_openssl
from test_tls_loopback_03 import anchor, leaf
from test_tls_openssl_loopback_04 import server

p=argparse.ArgumentParser()
p.add_argument('--cert-bundle',type=Path,required=True)
p.add_argument('--authorized',action='store_true',required=True)
a=p.parse_args()
if not a.authorized:
    raise PermissionError("Only authorized local lab")
openssl="/usr/bin/openssl"
timings={}
def phase(name, fn):
    start=time.perf_counter()
    value=fn()
    timings[name]=round((time.perf_counter()-start)*1000,3)
    return value

def native_fingerprints(raw):
    out=set()
    for pem in re.findall(rb'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',raw,re.S):
        der=subprocess.run([openssl,'x509','-outform','DER'],input=pem,capture_output=True,check=True,timeout=3).stdout
        out.add(hashlib.sha256(der).hexdigest())
    return out

with tempfile.TemporaryDirectory(prefix="qrypt-product-quality-") as work:
    d=Path(work)
    data=a.cert_bundle.read_bytes()  # explicitly authorized selected public bundle, never reported verbatim
    if len(data)>2_000_000:
        raise ValueError("bundle too large")
    (d/'bundle.crt').write_bytes(data)
    cert=phase('collect_certificate_ms',lambda:collect_file(d/'bundle.crt',authorized=True))
    truth=phase('openssl_reference_ms',lambda:native_fingerprints(data))
    returned={r['sha256'] for r in cert['rows']}
    assert truth and truth==returned
    component=phase('collect_packages_ms',lambda:python_inventory(authorized=True))
    pem, digest=anchor(d,'root')
    leaf(d,'ok','127.0.0.1','1')
    inventory=d/'inventory.csv'
    inventory.write_text('id,role,algorithm,duration_months,confidentiality_months,criticality,depends_on,evidence\n'
                         'ca,signature,ECDSA,6,,5,,operator-lab-ca\n'
                         'gateway,key-establishment,ECDH,4,120,5,ca,operator-lab-gateway\n',encoding='ascii')
    session=PlanningSession()
    plan=phase('plan_declared_ms',lambda:session.analyze(inventory,(60,120),'org-a',authorized=True))
    r=ObservationRegister('org-a')
    for payload in (cert,component):
        assert r.add('lab-linux',encode(payload),authorized=True)
    for ver in ('3.5.9','3.5.11','3.5.10-metadata'):
        with patch("qryptpath.tls_openssl_loopback_04._command",return_value=f"OpenSSL {ver} fixture (Library: OpenSSL {ver} fixture)") as cmd:
            try: observe_openssl("org-a","gateway","lab","127.0.0.1",1,pem,digest,authorized=True)
            except ValueError as err: assert str(err)=='unqualified OpenSSL version' and cmd.call_count==1
            else: raise AssertionError("Unqualified provider admitted")
    with patch("qryptpath.tls_openssl_loopback_04._command",return_value="OpenSSL 3.5.10 fixture (Library: OpenSSL 3.5.6 fixture)") as cmd:
        try: observe_openssl("org-a","gateway","lab","127.0.0.1",1,pem,digest,authorized=True)
        except ValueError as err: assert str(err)=='unqualified OpenSSL version' and cmd.call_count==1
        else: raise AssertionError("Mixed provider admitted")
    captures=[]
    for group in ('X25519','X25519MLKEM768'):
        with server(d,group) as (port,proc):
            if not captures:
                mappings=phase('process_mapping_ms',lambda:collect(proc.pid,'lab-gateway',authorized=True))
                names={x['library'] for x in mappings['rows']}
                assert {'libssl.so.3','libcrypto.so.3'}.issubset(names),names
                assert r.add('lab-linux',encode(mappings),authorized=True)
            data=phase(group+'_ms',lambda:session.observe_tls_lab('gateway','controlled-change','127.0.0.1',port,pem,digest,
                        authorized=True,provider='openssl-3.5.6'))
            stdout,_=proc.communicate(timeout=3)
        assert proc.returncode==0 and b"1 server accepts that finished" in stdout
        assert data['group']==group and not data['pqc_assurance'] and not data['migration_authorized']
        tls_out=d/(group+'.json')
        session.export_tls_lab(tls_out,plaintext_confirmed=True)
        bom=json.loads(tls_out.read_bytes())
        props={x['name']:x['value'] for x in bom['metadata']['properties']}
        assert json.loads(props['qryptpath:tls-local-runtime-observation-04'])==data
        linked=json.loads(props['qryptpath:tls-inventory-review-03'])['linked_contexts']
        assert [(x['asset'],x['inventory_dependencies']) for x in linked]==[('gateway',['ca'])]
        captures.append(data)
    assert captures[0]['leaf_sha256']==captures[1]['leaf_sha256']
    assert captures[0]['cipher_suite']==captures[1]['cipher_suite']
    assert captures[0]['handshake_signature']==captures[1]['handshake_signature']=='ecdsa_secp256r1_sha256'
    assert captures[0]['leaf_certificate_signature_oid']==captures[1]['leaf_certificate_signature_oid']
    assert plan==session._report
    assert r.add('lab-linux',encode(cert),authorized=True) is False
    try: r.merge(ObservationRegister('org-b'),authorized=True)
    except ValueError as e: assert str(e)=="register scope mismatch"
    else: raise AssertionError("Wrong org accepted")
    target=d/'register.cdx.json'
    phase('cbom_export_ms',lambda:export_cbom(r,target,plaintext_confirmed=True))
    register_export=json.loads(target.read_bytes())
    types=Counter(x['type'] for x in register_export['components'])
    observed_fp={h['content'] for x in register_export['components'] for h in x.get('hashes',[]) if h['alg']=='SHA-256'}
    assert observed_fp==truth
    for language in ('fr','en'):
        report=d/(language+'.html')
        session.export(report,plaintext_confirmed=True,language=language)
        assert 'gateway' in report.read_text() and 'ca' in report.read_text()
    print(json.dumps(dict(provider=captures[0]['runtime'], truth_certs=len(truth), returned_certs=len(returned),
        collected_package_metadata=component['total'], mapped_library_names=sorted(names), cbom_component_types=types,
        same_certificate=True,same_cipher=captures[0]['cipher_suite'],same_certificate_verify=captures[0]['handshake_signature'],
        groups=[x['group'] for x in captures], retained_dependency='gateway -> ca (declared; untouched)',
        false_positive_fingerprints=0, missed_fingerprints=0, metadata_only=True,
        migrations_executed=0, reports_exported=['FR','EN'], duplicate='deduplicated', foreign_organization='refused-by-merge',
        optional_scope='no dPKG database; no native Windows/AD CS/SSH/cloud accounts; no GUI',
        extra_version_denials=4, timings_ms=timings),indent=2,sort_keys=True))
