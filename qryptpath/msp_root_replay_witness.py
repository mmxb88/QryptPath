"""R5.52: external exact-state witness contract for replay-resistant roots.

No default backend, no network or hardware authority supplied. Deployment
requires an independent, durable, linearizable, non-rollbackable authority
and exclusive trusted service ownership (no concurrently served root clones).
The authority must never reset a provisioned scope. A lost CAS acknowledgement
or failed local commit after CAS leaves a mismatch; no automatic reconciliation.
"""
import hashlib
import hmac
from abc import ABC, abstractmethod

from .msp_anchored_portfolio import MutationAnchor
from .msp_cipher_restore import RestoreExternal
from .msp_external_store import _hex
from .msp_sqlite import encode, MAX_REV


class ReplayWitness(ABC):
    """Independent authority contract, NOT an implementation of permanence."""

    @abstractmethod
    def enroll(self, scope, digest):
        """Trusted fresh bootstrap only; reject existing scope permanently."""

    @abstractmethod
    def read(self, scope):
        """Return current (counter, digest), or fail; never cached."""

    @abstractmethod
    def advance(self, scope, expected, digest):
        """Durable exact CAS; return (expected counter + 1, digest)."""


def _scope(kind, identity, client):
    return hashlib.sha256(encode(['qryptpath-root-witness-scope-v1',
                                  kind, identity, client]).encode()).hexdigest()


def _digest(scope, row):
    # Include the exact pending tag, not just generation or pending boolean.
    return hashlib.sha256(encode(['qryptpath-root-witness-state-v1',
                                  scope, row]).encode()).hexdigest()


def _receipt(value):
    if (type(value) is not tuple or len(value) != 2
            or type(value[0]) is not int or not 0 <= value[0] <= MAX_REV):
        raise PermissionError('invalid witness receipt')
    _hex(value[1])
    return value


def enroll_fresh(root, witness):
    """Explicit trusted enrollment of an authenticated generation-zero root.

    Caller must prove this is fresh provisioning, not an old unanchored root.
    Existing witness scopes must not be replaced even if local state is lost.
    """
    if not isinstance(witness, ReplayWitness):
        raise PermissionError('independent witness required')
    if type(root) is MutationAnchor:
        kind = 'portfolio'
    elif type(root) is RestoreExternal:
        kind = 'backup-policy'
    else:
        raise ValueError('dedicated fresh root required')
    scope = _scope(kind, root.identity, root.client)
    with root._transaction() as db:
        row = root._read(db)
        if row[2] != 0 or row[4] is not None:
            raise PermissionError('fresh unreserved root required')
        digest = _digest(scope, row)
        expected = (0, digest)
        if _receipt(witness.enroll(scope, digest)) != expected:
            raise PermissionError('witness enrollment uncertain')
        if _receipt(witness.read(scope)) != expected:
            raise PermissionError('witness enrollment mismatch')
    return scope


class _WitnessedRoot:
    def __init__(self, path, identity, client_key, service_key, *, witness):
        if not isinstance(witness, ReplayWitness):
            raise PermissionError('independent witness required')
        self.witness = witness
        super().__init__(path, identity, client_key, service_key)

    @classmethod
    def initialize(cls, *args, **kwargs):
        raise PermissionError('explicit independent enrollment required')

    @classmethod
    def provision(cls, *args, **kwargs):
        raise PermissionError('explicit independent enrollment required')

    @property
    def witness_scope(self):
        return _scope(self._witness_kind, self.identity, self.client)

    def _match(self, row):
        scope = self.witness_scope
        receipt = _receipt(self.witness.read(scope))
        if not hmac.compare_digest(receipt[1], _digest(scope, row)):
            raise PermissionError('external witness state mismatch')
        return receipt

    def _read(self, db):
        row = super()._read(db)
        self._match(row)
        return row

    def _write(self, db, row):
        previous = super()._read(db)
        expected = self._match(previous)
        if expected[0] == MAX_REV:
            raise PermissionError('witness counter exhausted')
        scope = self.witness_scope
        digest = _digest(scope, row)
        successor = (expected[0]+1, digest)
        # Advance first, even for READY -> PENDING at the same root generation.
        # If anything fails after this, the old local root is no longer valid.
        if _receipt(self.witness.advance(scope, expected, digest)) != successor:
            raise PermissionError('witness advancement uncertain')
        if _receipt(self.witness.read(scope)) != successor:
            raise PermissionError('witness advancement mismatch')
        super()._write(db, row)


class WitnessedMutationAnchor(_WitnessedRoot, MutationAnchor):
    _witness_kind = 'portfolio'


class WitnessedRestoreExternal(_WitnessedRoot, RestoreExternal):
    _witness_kind = 'backup-policy'
