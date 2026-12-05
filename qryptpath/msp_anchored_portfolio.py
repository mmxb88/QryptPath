"""R5.49 service-side mandatory checkpoint admission for audited SQLCipher.

Trusted service owns both portfolio and anchor, keys, directories and ancestors.
A durable pending reservation precedes each changed local commit. No automatic
recovery, no runtime activation, no client-facing mutation endpoint in this lot.
"""
import hmac
import os
import secrets
import time
from contextlib import contextmanager

from .msp_backup_encrypted import _connect
from .msp_portfolio_encrypted import EncryptedPortfolio, _keys
from .msp_restore import _inspect_connection
from .msp_restore_anchor import RestoreAnchor, _private_root, _reference
from .msp_sealed import seal
from .msp_sqlite import encode, MAX_REV


class MutationAnchor(RestoreAnchor):
    """Service-owned root with purpose-separated exact mutation reservations."""
    def _mutation_tag(self, generation, old, new, ticket):
        return hmac.digest(self.key, encode(['qryptpath-portfolio-mutation-v1',
            self.identity, self.client, generation, old, new, ticket]).encode(), 'sha256').hex()

    def _reserve_mutation(self, context, before, after):
        old, new = _reference(context, before), _reference(context, after)
        if (before['instance'] != after['instance']
                or after['sequence'] != before['sequence']+1
                or after['highwater'] < before['highwater'] or old == new):
            raise PermissionError('invalid mutation successor')
        _private_root(self.path)
        with self._transaction() as db:
            identity, client, gen, current, pending = self._read(db)
            if pending is not None or current != old or gen == MAX_REV:
                raise PermissionError('mutation reservation denied')
            ticket = secrets.token_hex(32)
            self._write(db, (identity, client, gen, current,
                             self._mutation_tag(gen, old, new, ticket)))
        return gen, old, new, ticket

    def _finish_mutation(self, reservation):
        gen, old, new, ticket = reservation
        _private_root(self.path)
        with self._transaction() as db:
            identity, client, current_gen, current, pending = self._read(db)
            if (current_gen != gen or current != old or pending is None
                    or not hmac.compare_digest(pending, self._mutation_tag(gen, old, new, ticket))):
                raise PermissionError('exact mutation reservation required')
            self._write(db, (identity, client, gen+1, new, None))

    def advance(self, *args, **kwargs):
        raise PermissionError('standalone advancement disabled for managed portfolio')


class AnchoredPortfolio(EncryptedPortfolio):
    """Service-internal object: all inherited audited operations use this gate."""

    def __init__(self, path, audit_key, storage_key, clock=time.time_ns, *, anchor, context):
        from .msp_root_replay_witness import WitnessedMutationAnchor
        if type(anchor) not in (MutationAnchor, WitnessedMutationAnchor):
            raise PermissionError('dedicated mutation anchor required')
        self.anchor = anchor
        self.context = context
        self._key, self._storage_key = _keys(audit_key, storage_key)
        if anchor.key in (self._key, self._storage_key):
            raise ValueError('distinct anchor and portfolio keys required')
        from .msp_backup_encrypted import _path
        self._path = _path(path)
        if os.path.samefile(self._path.parent, anchor.path.parent):
            raise ValueError('independent anchor directory required')
        self._clock = clock
        with self._transaction() as db:
            self._verify(db)

    @classmethod
    def initialize(cls, *args, **kwargs):
        raise PermissionError('explicit trusted offline provisioning required')

    @contextmanager
    def _transaction(self):
        db = _connect(self._path, self._storage_key)
        try:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('PRAGMA cipher_integrity_check').fetchall():
                raise PermissionError('encrypted page integrity mismatch')
            before = _inspect_connection(db, self._key)
            # Admit before exposing a transaction; reject pending/stale roots.
            with self.anchor.guard(self.context, before):
                pass
            yield db
            db.execute('UPDATE state_seal SET mac=? WHERE id=1', (seal(db, self._key),))
            after = _inspect_connection(db, self._key, anchor=before)
            if after == before:
                # Even diagnostic/no-op transactions must remain current.
                with self.anchor.guard(self.context, before):
                    db.commit()
                return
            reservation = self.anchor._reserve_mutation(self.context, before, after)
            db.commit()
            # Verify the committed successor before clearing durable PENDING.
            db.execute('BEGIN IMMEDIATE')
            actual = _inspect_connection(db, self._key)
            if actual != after or db.execute('PRAGMA cipher_integrity_check').fetchall():
                raise PermissionError('committed mutation mismatch')
            self.anchor._finish_mutation(reservation)
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
