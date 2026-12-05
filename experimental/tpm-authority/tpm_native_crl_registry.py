"""Opt-in native authenticated simulator-only CRL registry. Distinct trusted simulator per role.
No automatic initialization, reset, fallback or hardware claim.
"""
from contextlib import contextmanager
import hmac
from pathlib import Path

from crl_registry import CRLRegistry,_scope,_snapshot,_digest,_number
from tpm_native_nv import NativeAnchor
from qryptpath.msp_authority_state_anchor import AnchoredWitnessStore
from qryptpath.msp_witness_authority_ipc import WitnessStore

class NativeTPMCRLRegistry(CRLRegistry):
    def __init__(self,store,*,ca_file,anchor):
        super().__init__(store,ca_file=ca_file)
        if type(anchor) is not NativeAnchor:
            raise PermissionError('explicit simulator anchor required')
        self.local=store
        self.store=AnchoredWitnessStore(store,anchor.identity,anchor=anchor)

    @contextmanager
    def guard(self,crl_file,ca_file):
        self._bound()
        if Path(ca_file).resolve(strict=True)!=self.ca:
            raise PermissionError('unexpected CRL trust configuration')
        # Lock the local state for the full RPC and independently verify its
        # exact commitment against NV. Rotation uses inherited signed CAS,
        # now through AnchoredWitnessStore, rather than the raw local store.
        with self.local._transaction() as db:
            rows=self.local._validate(db)
            self.store._check(rows)
            current=rows[self.scope]
            raw=_snapshot(crl_file)
            if not hmac.compare_digest(current[1],_digest(raw)):
                raise PermissionError('CRL differs from admitted registry state')
            _number(self.ca,raw,fresh=True)
            yield raw,bytes.fromhex(current[1])
