"""Experimental registrar, offline MakeCredential only; no TPM access.
Single trusted process and protected response channel. Not physical attestation.
"""
import hashlib
import hmac
import secrets
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from tpm_ek_evidence import verify

def ak_name(public):
    # Narrow TPM2B_PUBLIC RSA-2048 RSASSA SHA256 restricted signing key.
    # Hash the complete TPMT_PUBLIC, not a caller-provided name or SPKI.
    if type(public) is not bytes or len(public)!=282:
        raise ValueError('AK public size')
    size,typ,alg,attrs,policy,sym,scheme,hash_alg,bits,exponent,n=struct.unpack(
        '>HHHIHHHHHIH',public[:26])
    if (size,typ,alg,attrs,policy,sym,scheme,hash_alg,bits,n)!=(
            280,1,11,0x50072,0,16,20,11,2048,256) or exponent not in (0,65537):
        raise ValueError('unsupported AK template')
    modulus=public[26:]
    if not modulus[0]&128 or not modulus[-1]&1:
        raise ValueError('invalid AK modulus')
    return b'\x00\x0b'+hashlib.sha256(public[2:]).digest()

class Challenge:
    """One pending challenge per instance; consumed on every response attempt."""
    def __init__(self):
        self._lock=threading.Lock()
        self._pending=None

    def issue(self,leaf_der,root_der,root_pin,observed_spki,ak_public):
        with self._lock:
            if self._pending is not None:
                raise PermissionError('pending challenge')
            if not verify(leaf_der,root_der,root_pin,observed_spki)['evidence_verified']:
                raise PermissionError('EK evidence rejected')
            key=load_der_public_key(observed_spki)
            if key.key_size!=2048:
                raise PermissionError('only RSA-2048 EK template')
            name=ak_name(ak_public)
            secret=secrets.token_bytes(32)
            token=secrets.token_hex(32)
            with tempfile.TemporaryDirectory(prefix='qp-activation-') as tmp:
                p=Path(tmp)
                (p/'ek.pem').write_bytes(key.public_bytes(Encoding.PEM,PublicFormat.SubjectPublicKeyInfo))
                r=subprocess.run(['/usr/bin/tpm2_makecredential','-Q','-T','none','-G','rsa',
                    '-u',str(p/'ek.pem'),'-s','-','-n',name.hex(),'-o',str(p/'blob')],
                    input=secret,capture_output=True,timeout=5,
                    env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
                if r.returncode:
                    raise PermissionError('MakeCredential failed')
                with (p/'blob').open('rb') as f:
                    blob=f.read(4097)
                if not 1<=len(blob)<=4096:
                    raise PermissionError('invalid credential blob')
            self._pending=(token,name,hashlib.sha256(observed_spki).digest(),secret,time.monotonic()+60)
            return token,blob

    def complete(self,token,ak_public,observed_spki,response):
        result=dict(status='rejected',activation_verified=False,hardware_verified=False,
                    provisioning_authorized=False,runtime_authorized=False)
        with self._lock:
            pending=self._pending
            self._pending=None
            if pending is None:
                return result
            expected,name,ek,secret,deadline=pending
            try:
                ok=(time.monotonic()<deadline and type(token) is str
                    and hmac.compare_digest(token,expected)
                    and type(response) is bytes and len(response)==32
                    and hmac.compare_digest(response,secret)
                    and hmac.compare_digest(ak_name(ak_public),name)
                    and type(observed_spki) is bytes and len(observed_spki)<=32768
                    and hmac.compare_digest(hashlib.sha256(observed_spki).digest(),ek))
            except (ValueError,TypeError):
                ok=False
            if ok:
                result.update(status='activation_response_verified_origin_unverified',activation_verified=True)
            return result
