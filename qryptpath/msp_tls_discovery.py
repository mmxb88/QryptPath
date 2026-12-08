"""Single explicitly authorized TLS endpoint observation, not a network scanner."""
import argparse
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
from html import escape
from datetime import datetime, timezone
from pathlib import Path
from .tls_evidence import CIPHERS, HYBRID, CLASSICAL, NAME

LABEL=re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')


def validate_endpoint(host,port):
    if type(host) is not str or not host.isascii() or not 1<=len(host)<=253:
        raise ValueError('invalid host')
    # Scoped IPv6 literals are not a portable single endpoint identity.
    if '%' in host:raise ValueError('scoped host unsupported')
    try:
        host=str(ipaddress.ip_address(host))
    except ValueError:
        if not all(LABEL.fullmatch(part) for part in host.split('.')):
            raise ValueError('one DNS name or IP address required')
        if all(c in '0123456789.' for c in host):
            raise ValueError('ambiguous numeric host')
        host=host.lower()
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError('invalid port')
    return host,port


def negotiated_metadata(tls,version):
    """Public TLS runtime API only. Missing or unfamiliar values never imply PQC."""
    def observed(method):
        getter=getattr(tls,method,None)
        if not callable(getter):return 'not-observed'
        try:value=getter()
        except (NotImplementedError,ValueError,OSError):return 'not-observed'
        return value if isinstance(value,str) and NAME.fullmatch(value) else 'not-observed'
    group=observed('group')
    # OpenSSL can return lowercase names (e.g. x25519). Canonicalize only
    # exact case-insensitive matches to the known groups; never guess aliases.
    known={name.lower():name for name in HYBRID | CLASSICAL}
    group=known.get(group.lower(),group)
    sig=observed('server_sigalg')
    category='unknown'
    if version=='TLSv1.3':
        if group in HYBRID:category='hybrid-pqc-group-observed'
        elif group in CLASSICAL:category='classical-group-observed'
    return dict(negotiated_key_exchange=group,server_handshake_signature=sig,
                key_exchange_classification=category)

def observe(host,port=443,*,authorized=False,cafile=None):
    if authorized is not True:
        raise PermissionError('explicit endpoint authorization required')
    host,port=validate_endpoint(host,port)
    context=ssl.create_default_context(cafile=cafile)
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    # No insecure fallback, client credentials, application request or retry.
    with socket.create_connection((host,port),timeout=5) as tcp:
        with context.wrap_socket(tcp,server_hostname=host) as tls:
            version=tls.version()
            cipher=tls.cipher()
            der=tls.getpeercert(binary_form=True)
            if version not in ('TLSv1.2','TLSv1.3') or not cipher or not der:
                raise ValueError('incomplete handshake observation')
            return {'schema':'qryptpath-msp-tls-observation-1',
                    'host':host,'port':port,
                    'observed_at':datetime.now(timezone.utc).isoformat(),
                    'protocol':version,'cipher_suite':cipher[0],
                    'certificate_sha256':hashlib.sha256(der).hexdigest(),
                    'trust_profile':'operator-supplied-ca' if cafile else 'runtime-default-trust',
                    'certificate_hostname_verified':True,
                    'handshake_completed':True,
                    'cipher_classification':'symmetric-policy-review' if version=='TLSv1.3' and cipher[0] in CIPHERS else 'manual-review-required',
                    **negotiated_metadata(tls,version),
                    'certificate_signature_algorithm':'not-observed',
                    'pqc_status':'unknown',
                    'migration_authorized':False,
                    'coverage':'one-successful-handshake-only',
                    'limitations':'Group and handshake signature are reported only if exposed by the runtime. Certificate signature algorithm, revocation, full server capabilities and post-quantum assurance are not established.'}


def migration_action(report,language='fr'):
    """Local advisory only; no risk score, compliance decision or migration."""
    if language not in ('fr','en'):raise ValueError('unsupported language')
    fr=language=='fr'
    def tr(a,b):return a if fr else b
    group=report.get('negotiated_key_exchange')
    category=report.get('key_exchange_classification')
    consistent=(report.get('schema')=='qryptpath-msp-tls-observation-1'
              and report.get('handshake_completed') is True
              and report.get('certificate_hostname_verified') is True
              and report.get('protocol')=='TLSv1.3'
              and report.get('pqc_status')=='unknown'
              and report.get('migration_authorized') is False)
    if consistent and isinstance(group,str) and group in CLASSICAL and category=='classical-group-observed':
        return tr('Planifier la revue de migration de cet échange classique : confirmer la durée de confidentialité, les dépendances et la compatibilité hybride avant tout changement.',
                  'Plan a migration review of this classical exchange: confirm confidentiality lifetime, dependencies and hybrid compatibility before any change.')
    if consistent and isinstance(group,str) and group in HYBRID and category=='hybrid-pqc-group-observed':
        return tr('Échange hybride observé : examiner encore les signatures, les certificats, les autres clients et les chemins de repli avant toute conclusion.',
                  'Hybrid exchange observed: still review signatures, certificates, other clients and fallback paths before drawing any conclusion.')
    return tr('Compléter les preuves : identifier le groupe réellement négocié avec un runtime compatible, puis confirmer les dépendances et les signatures.',
              'Complete the evidence: identify the actual negotiated group using a compatible runtime, then confirm dependencies and signatures.')


def render_tls(report,language='fr'):
    if language not in ('fr','en'): raise ValueError('unsupported language')
    fr=language=='fr'
    def tr(a,b): return a if fr else b
    def e(value): return escape(str(value),quote=True)
    title=tr('Observation cryptographique TLS','TLS cryptographic observation')
    fields=[
        (tr('Serveur','Endpoint'),report['host']),
        (tr('Port','Port'),report['port']),
        (tr('Date UTC','UTC time'),report['observed_at']),
        (tr('Protocole','Protocol'),report['protocol']),
        (tr('Suite cryptographique','Cipher suite'),report['cipher_suite']),
        (tr('Empreinte du certificat','Certificate fingerprint'),report['certificate_sha256']),
        (tr('Profil de confiance','Trust profile'),report['trust_profile']),
        (tr('Échange de clés','Key exchange'),report.get('negotiated_key_exchange','not-observed')),
        (tr('Signature de la poignée de main','Handshake signature'),report.get('server_handshake_signature','not-observed')),
        (tr('Classification du groupe','Group classification'),report.get('key_exchange_classification','unknown')),
        (tr('Signature du certificat','Certificate signature'),tr('Non observée','Not observed')),
        (tr('Statut post-quantique','Post-quantum status'),tr('Inconnu','Unknown')),
    ]
    rows=''.join('<tr><th scope="row">'+e(k)+'</th><td>'+e(v)+'</td></tr>' for k,v in fields)
    note=tr('Les champs du rapport décrivent au plus une connexion TLS sous le profil de confiance déclaré. Ce document ne vérifie pas indépendamment la provenance ni l\'authenticité du rapport. Le groupe et la signature de la poignée de main ne sont affichés que si le runtime les expose. La signature du certificat, la révocation et la couverture complète des capacités du serveur ne sont pas établies. Aucune conclusion PQC ou autorisation de migration.',
            'The report fields describe at most one TLS handshake under the declared trust profile. This document does not independently verify the report\'s provenance or authenticity. Group and handshake signature are shown only if exposed by the runtime. Certificate signature, revocation and full server capability coverage are not established. No PQC conclusion or migration authorization.')
    action=migration_action(report,language)
    return f"""<!doctype html><html lang="{language}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>{e(title)}</title><style>body{{font:15px/1.5 system-ui,sans-serif;background:#f3f6f8;color:#172d40;margin:0}}main{{max-width:950px;margin:auto;padding:24px}}header{{font-weight:800;color:#12665d}}aside{{background:#fff5df;border-left:4px solid #b77922;padding:16px}}table{{margin:20px 0;border-collapse:collapse;background:white;width:100%}}th,td{{text-align:left;padding:10px;border-bottom:1px solid #dbe4eb;overflow-wrap:anywhere}}footer{{color:#53677b}}</style></head><body><main><header>QryptPath / MSP PILOT</header><h1>{e(title)}</h1><aside>{e(note)}</aside><table>{rows}</table><h2>{tr('Prochaine action','Next action')}</h2><p>{e(action)}</p><footer>© 2026 Maher Daoud-Brikci · MIT</footer></main></body></html>"""


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('host')
    p.add_argument('--port',type=int,default=443)
    p.add_argument('--authorized',action='store_true',help='confirm permission to connect to this exact endpoint')
    p.add_argument('--ca-file',type=Path)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        if a.output.exists(): raise FileExistsError('choose new output path')
        r=observe(a.host,a.port,authorized=a.authorized,cafile=a.ca_file)
        with a.output.open('x',encoding='utf-8') as f:
            json.dump(r,f,sort_keys=True,indent=2)
            f.write('\n')
    except (ValueError,TypeError,OSError,RecursionError) as exc:
        print('TLS observation refused: '+type(exc).__name__,file=sys.stderr)
        return 2
    return 0


if __name__=='__main__': raise SystemExit(main())
