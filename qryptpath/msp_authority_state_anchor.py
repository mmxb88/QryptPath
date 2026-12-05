"""R6.3: bind the complete witness authority state to an external anchor.

The anchor must durably and independently commit the exact next state,
not merely increment a scalar counter. No production backend is supplied.
Trusted quiescent bootstrap, exclusive writers and independently protected
anchor identity/configuration are mandatory. Ambiguity fails closed.
"""
import hashlib
import hmac
from abc import ABC, abstractmethod

from .msp_witness_authority_ipc import WitnessStore,WitnessServer
from .msp_root_replay_witness import _receipt
from .msp_external_store import _hex
from .msp_sqlite import MAX_REV,encode


class AuthorityAnchor(ABC):
    """External exact-state CAS contract; not a permanence implementation."""

    @abstractmethod
    def read(self,identity):
        """Fresh authenticated receipt (global sequence, exact digest)."""

    @abstractmethod
    def advance(self,identity,expected,digest):
        """Atomic durable CAS, returning the exact successor receipt."""


def _commitment(identity,rows):
    return hashlib.sha256(encode(['qryptpath-authority-state-v1',identity,
        [[s,*rows[s]] for s in sorted(rows)]]).encode()).hexdigest()


def _sequence(rows):
    n=sum(receipt[0] for receipt in rows.values())
    if n>MAX_REV:
        raise PermissionError('global authority counter exhausted')
    return n


def fresh_commitment(store,identity):
    """Trusted offline preparation only; zero counters are not freshness proof."""
    if type(store) is not WitnessStore:
        raise PermissionError('dedicated bootstrap store required')
    identity=_hex(identity)
    with store._transaction() as db:
        rows=store._validate(db)
        if _sequence(rows)!=0:
            raise PermissionError('fresh authority required')
        return (0,_commitment(identity,rows))


class AnchoredWitnessStore:
    """Opt-in wrapper; the underlying store must never serve clients directly."""

    def __init__(self,store,identity,*,anchor):
        if type(store) is not WitnessStore or not isinstance(anchor,AuthorityAnchor):
            raise PermissionError('dedicated store and external anchor required')
        self._store=store
        self.identity=_hex(identity)
        self.anchor=anchor
        self.path=store.path
        self.scopes=store.scopes
        with store._transaction() as db:
            self._check(store._validate(db))

    def _check(self,rows):
        expected=(_sequence(rows),_commitment(self.identity,rows))
        receipt=_receipt(self.anchor.read(self.identity))
        if receipt[0]!=expected[0] or not hmac.compare_digest(receipt[1],expected[1]):
            raise PermissionError('authority state anchor mismatch')
        return expected

    def read(self,scope):
        _hex(scope)
        with self._store._transaction() as db:
            rows=self._store._validate(db)
            self._check(rows)
            if scope not in rows:
                raise PermissionError('unknown scope')
            return rows[scope]

    def advance(self,scope,expected,digest):
        _hex(scope); _receipt(expected); _hex(digest)
        s=self._store
        with s._transaction() as db:
            rows=s._validate(db)
            current=self._check(rows)
            if (scope not in rows or rows[scope]!=expected or
                    expected[0]==MAX_REV or current[0]==MAX_REV or digest==expected[1]):
                raise PermissionError('exact CAS required')
            row=(scope,expected[0]+1,digest)
            successor=dict(rows); successor[scope]=row[1:]
            target=(_sequence(successor),_commitment(self.identity,successor))
            if target[0]!=current[0]+1:
                raise PermissionError('invalid authority successor')
            # External commit first. Any failure after it leaves a mismatch.
            if _receipt(self.anchor.advance(self.identity,current,target[1]))!=target:
                raise PermissionError('authority anchor advancement uncertain')
            if _receipt(self.anchor.read(self.identity))!=target:
                raise PermissionError('authority anchor advancement mismatch')
            if db.execute('UPDATE witness SET counter=?,digest=?,tag=? WHERE scope=? AND counter=? AND digest=?',
                          (row[1],digest,s._tag(s.key,row),scope,*expected)).rowcount!=1:
                raise PermissionError('local CAS conflict')
            if s._validate(db)!=successor:
                raise PermissionError('local authority successor mismatch')
        return row[1:]


class AnchoredWitnessServer(WitnessServer):
    """Explicit admission; legacy server refuses the new wrapper."""
    def __init__(self,store,path,owners):
        if type(store) is not AnchoredWitnessStore:
            raise PermissionError('externally anchored authority required')
        # Reuse the existing UID and socket validation, then replace the
        # dispatch target before a socket can be bound or a request served.
        super().__init__(store._store,path,owners)
        self.store=store
