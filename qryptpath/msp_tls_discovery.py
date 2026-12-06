"""Single explicitly authorized TLS endpoint observation, not a network scanner."""
import argparse
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from pathlib import Path
from .tls_evidence import CIPHERS

LABEL=re.compile(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z')


def validate_endpoint(host,port):
    if type(host) is not str or not host.isascii() or not 1<=len(host)<=253:
        raise ValueError('invalid host')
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
                    'negotiated_key_exchange':'not-observed',
                    'certificate_signature_algorithm':'not-observed',
                    'pqc_status':'unknown',
                    'migration_authorized':False,
                    'coverage':'one-successful-handshake-only',
                    'limitations':'No negotiated group, certificate algorithm, revocation, server capability enumeration or post-quantum assurance established.'}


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
