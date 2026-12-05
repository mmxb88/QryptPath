"""Experimental direct-root CRL registry. Trusted offline operator and CA.
Protect the registry independently of CRL files; replay of both is not prevented.
No automatic adoption, reset, repair, download or fallback.
"""
import ctypes
import hashlib
import hmac
import os
from pathlib import Path
from contextlib import contextmanager

from qryptpath.msp_external_store import _hex
from qryptpath.msp_witness_authority_ipc import WitnessStore

LIBRARY='/opt/qryptpath/libqp_pinned_crl_transport.so'
LIMIT=65536

def _snapshot(path):
    with open(path,'rb') as f:
        raw=f.read(LIMIT+1)
    if not 1<=len(raw)<=LIMIT:
        raise PermissionError('invalid CRL size')
    return raw

def _digest(raw):
    return hashlib.sha256(raw).hexdigest()

def _scope(ca):
    # Bind the exact trusted CA file and profile; one dedicated registry per role.
    return _digest(b'qryptpath-direct-root-crl-v1\0'+_snapshot(ca))

def _number(ca,raw,*,fresh):
    lib=ctypes.CDLL(LIBRARY)
    lib.qp_crl_number.argtypes=[ctypes.c_char_p,ctypes.c_void_p,ctypes.c_int,
                               ctypes.c_int,ctypes.POINTER(ctypes.c_uint64)]
    lib.qp_crl_number.restype=ctypes.c_int
    value=ctypes.c_uint64()
    buf=ctypes.create_string_buffer(raw)
    if lib.qp_crl_number(os.fsencode(ca),buf,len(raw),int(fresh),ctypes.byref(value))!=1:
        raise PermissionError('invalid signed CRL metadata')
    return value.value

def prepare_initial(ca_file,crl_file):
    """Trusted quiescent provisioning only. A valid old CRL is not fresh proof."""
    ca=Path(ca_file).resolve(strict=True)
    raw=_snapshot(crl_file)
    _number(ca,raw,fresh=True)
    return {_scope(ca):_digest(raw)}

class CRLRegistry:
    def __init__(self,store,*,ca_file):
        self.ca=Path(ca_file).resolve(strict=True)
        self.scope=_scope(self.ca)
        if type(store) is not WitnessStore or store.scopes!={self.scope}:
            raise PermissionError('dedicated authenticated CRL registry required')
        self.store=store

    def _bound(self):
        if not hmac.compare_digest(_scope(self.ca),self.scope):
            raise PermissionError('CRL registry CA configuration changed')

    def rotate(self,old_file,new_file):
        """Explicit offline CAS; retain the prior exact signed list for rotation."""
        self._bound()
        old,new=_snapshot(old_file),_snapshot(new_file)
        expected=self.store.read(self.scope)
        if not hmac.compare_digest(expected[1],_digest(old)):
            raise PermissionError('old CRL does not match registry')
        previous=_number(self.ca,old,fresh=False)
        successor=_number(self.ca,new,fresh=True)
        if successor<=previous:
            raise PermissionError('CRL number must strictly increase')
        return self.store.advance(self.scope,expected,_digest(new))

    @contextmanager
    def guard(self,crl_file,ca_file):
        """Hold the registry transaction through one authenticated RPC.
        Native TLS consumes the same snapshot, not a reopened CRL path.
        Distinct client/server registries required to avoid lock contention.
        """
        self._bound()
        if Path(ca_file).resolve(strict=True)!=self.ca:
            raise PermissionError('unexpected CRL trust configuration')
        with self.store._transaction() as db:
            current=self.store._validate(db)[self.scope]
            raw=_snapshot(crl_file)
            if not hmac.compare_digest(current[1],_digest(raw)):
                raise PermissionError('CRL differs from admitted registry state')
            _number(self.ca,raw,fresh=True)
            yield raw,bytes.fromhex(_hex(current[1]))
