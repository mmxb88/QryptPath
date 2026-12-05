"""Laboratory-only evidence. No platform trust or runtime authorization."""
import hashlib
import hmac
import struct
import threading
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa,padding
from tpm_credential_challenge import Challenge,ak_name

# One explicit bank, exactly PCR 0 and 7, ordered by index.
SELECTION=b'\x00\x00\x00\x01\x00\x0b\x03\x81\x00\x00'

def qualification(token,secret):
    if type(token) is not str or len(token)!=64 or type(secret) is not bytes or len(secret)!=32:
        raise ValueError('invalid activation context')
    raw=bytes.fromhex(token)
    if raw.hex()!=token:
        raise ValueError('noncanonical token')
    return hashlib.sha256(b'QryptPath R8.4 quote\x00'+raw+secret).digest()

def verify_quote(public,message,signature,nonce,expected_pcrs):
    """Verify exact raw TPMS_ATTEST and marshaled TPMT_SIGNATURE.
    expected_pcrs: trusted ordered 64-byte PCR0 || PCR7, never claimant policy.
    """
    try:
        ak_name(public)
        if (type(message) is not bytes or len(message)!=145
            or type(signature) is not bytes or len(signature)!=262
            or type(nonce) is not bytes or len(nonce)!=32
            or type(expected_pcrs) is not bytes or len(expected_pcrs)!=64):
            return False
        # magic, type, qualifiedSigner TPM2B_NAME, extraData TPM2B_DATA.
        if message[:10]!=b'\xffTCG\x80\x18\x00\x22\x00\x0b':
            return False
        if message[42:44]!=b'\x00\x20' or not hmac.compare_digest(message[44:76],nonce):
            return False
        # clockInfo.safe must be true; clock/counters are not trusted wall time.
        if message[92]!=1:
            return False
        if message[101:111]!=SELECTION or message[111:113]!=b'\x00\x20':
            return False
        if not hmac.compare_digest(message[113:],hashlib.sha256(expected_pcrs).digest()):
            return False
        if signature[:6]!=b'\x00\x14\x00\x0b\x01\x00':
            return False
        key=rsa.RSAPublicNumbers(65537,int.from_bytes(public[26:],'big')).public_key()
        key.verify(signature[6:],message,padding.PKCS1v15(),hashes.SHA256())
        return True
    except Exception:
        return False

class QuoteChallenge:
    """One activation and one quote together, under the same trusted verifier."""
    def __init__(self,expected_pcrs):
        if type(expected_pcrs) is not bytes or len(expected_pcrs)!=64:
            raise ValueError('explicit trusted PCR baseline required')
        self._baseline=expected_pcrs
        self._activation=Challenge()
        self._lock=threading.Lock()

    def issue(self,*args):
        with self._lock:
            return self._activation.issue(*args)

    def complete(self,token,public,spki,response,message,signature):
        result=dict(status='rejected',activation_verified=False,quote_verified=False,
                    hardware_verified=False,provisioning_authorized=False,runtime_authorized=False)
        with self._lock:
            activation=self._activation.complete(token,public,spki,response)
            if not activation['activation_verified']:
                return result
            result['activation_verified']=True
            if verify_quote(public,message,signature,qualification(token,response),self._baseline):
                result.update(status='simulated_quote_evidence_verified_origin_unverified',quote_verified=True)
            return result
