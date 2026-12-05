"""Integrate backup operations with exact-successor key transitions.

A separate purpose-bound reservation prevents transition recovery from
acknowledging an interrupted backup. Ambiguous backup operations stay blocked.
"""
import hmac
import secrets
from .msp_backup_transition import TransitionExternal, TransitionRegistry
from .msp_backup_keys import _admit
from .msp_backup_intent import stage, finish
from .msp_backup_publish import NAME
from .msp_external_store import _hex
from .msp_sqlite import encode, MAX_REV


class IntegratedExternal(TransitionExternal):
    def _operation_tag(self, generation, previous, kind, name, ticket):
        return hmac.digest(self.key, encode([
            'qryptpath-backup-operation-v1', self.identity, self.client,
            generation, previous, kind, name, ticket
        ]).encode(), 'sha256').hex()

    @staticmethod
    def _scope(kind, name):
        if type(kind) is not str or kind not in ('stage', 'finish'):
            raise ValueError('invalid backup operation')
        if type(name) is not str or not NAME.fullmatch(name):
            raise ValueError('invalid backup name')

    def begin_backup(self, expected, kind, name):
        self._scope(kind, name)
        if (type(expected) is not tuple or len(expected) != 3
                or type(expected[0]) is not int or expected[2] is not False):
            raise ValueError('invalid expected state')
        _hex(expected[1])
        with self._transaction() as db:
            identity, client, generation, previous, pending = self._read(db)
            if (pending is not None or generation == MAX_REV
                    or expected != (generation, previous, False)):
                raise PermissionError('backup reservation denied')
            ticket = secrets.token_hex(32)
            tag = self._operation_tag(generation, previous, kind, name, ticket)
            self._write(db, (identity, client, generation, previous, tag))
        return ticket

    def end_backup(self, expected, kind, name, ticket):
        self._scope(kind, name)
        _hex(ticket)
        if (type(expected) is not tuple or len(expected) != 3
                or type(expected[0]) is not int or expected[2] is not True):
            raise ValueError('invalid expected pending state')
        _hex(expected[1])
        with self._transaction() as db:
            identity, client, generation, previous, pending = self._read(db)
            if (pending is None or generation == MAX_REV
                    or expected != (generation, previous, True)
                    or not hmac.compare_digest(pending, self._operation_tag(
                        generation, previous, kind, name, ticket))):
                raise PermissionError('exact backup reservation required')
            self._write(db, (identity, client, generation+1, previous, None))
        return generation+1, previous, False


class IntegratedRegistry(TransitionRegistry):
    """Fresh dedicated laboratory registry; callers cannot bypass admission."""
    def _backup(self, writing, data_dir, receipt_dir, name, state_key,
                backup_key, receipt_key, context, expected, raw=None):
        kind = 'stage' if writing else 'finish'
        with self._transaction() as (_, policy, current):
            scoped = _admit(policy, current[1], backup_key, context, writing)
            ticket = self.external.begin_backup(current, kind, name)
            if writing:
                result = stage(data_dir, receipt_dir, name, raw, state_key,
                               backup_key, receipt_key, scoped, expected)
            else:
                result = finish(data_dir, receipt_dir, name, state_key,
                                backup_key, receipt_key, scoped, expected)
        # Acknowledgment only after successful local operation and transaction.
        # No retry, clearing, or replay on any exception.
        self.external.end_backup((current[0], current[1], True), kind, name, ticket)
        return result
