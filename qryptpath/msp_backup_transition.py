"""Prospective exact-successor recovery for backup policy changes only."""
import hmac
import json
import sqlite3
from pathlib import Path
from .msp_external_store import PersistentExternal, _hex
from .msp_backup_registry import BackupRegistry, SCHEMA, LIMIT
from .msp_backup_keys import change, reference
from .msp_sqlite import encode, MAX_REV


class TransitionExternal(PersistentExternal):
    """Fresh dedicated laboratory service; generic claims deliberately denied."""
    def claim(self, expected):
        raise PermissionError('generic claim disabled')

    def finish(self, claim, new_mac):
        raise PermissionError('generic finish disabled')

    def _intent(self, generation, previous, successor):
        return hmac.digest(self.key, encode(['qryptpath-backup-transition-v1', self.identity,
                           self.client, generation, previous, successor]).encode(), 'sha256').hex()

    def reserve(self, expected, successor):
        _hex(successor)
        with self._transaction() as db:
            identity, client, generation, previous, pending = self._read(db)
            if (type(expected) is not tuple or len(expected) != 3 or type(expected[0]) is not int
                    or expected[2] is not False or expected != (generation, previous, False)
                    or pending is not None or generation == MAX_REV or successor == previous):
                raise PermissionError('transition reservation denied')
            tag = self._intent(generation, previous, successor)
            self._write(db, (identity, client, generation, previous, tag))

    def complete(self, expected, successor):
        _hex(successor)
        with self._transaction() as db:
            identity, client, generation, previous, pending = self._read(db)
            if (type(expected) is not tuple or len(expected) != 3 or type(expected[0]) is not int
                    or expected[2] is not True or expected != (generation, previous, True)
                    or pending is None or generation == MAX_REV or successor == previous
                    or not hmac.compare_digest(pending, self._intent(generation, previous, successor))):
                raise PermissionError('exact reserved successor required')
            self._write(db, (identity, client, generation+1, successor, None))
        return generation+1, successor, False


class TransitionRegistry(BackupRegistry):
    def change(self, expected, *, new_key=None, revoke=None):
        with self._transaction() as (db, policy, current):
            if expected != current:
                raise PermissionError('stale registry reference')
            successor = change(policy, current[1], new_key=new_key, revoke=revoke)
            digest = reference(successor)
            self.external.reserve(current, digest)
            db.execute('UPDATE policy SET body=? WHERE id=1', (encode(successor),))
        self.external.complete((current[0], current[1], True), digest)
        return dict(policy=successor, reference=digest, generation=current[0]+1)

    def _backup(self, *args, **kwargs):
        raise PermissionError('transition-only laboratory registry')


def recover_transition(path, external, expected_pending):
    """Explicitly acknowledge only an already committed, reserved successor.

    No local policy write, no cancellation, no backup replay. Caller must
    quiesce all registry writers and use the dedicated service interface.
    """
    db = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=rw', uri=True, isolation_level=None, timeout=10)
    try:
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN IMMEDIATE')
        if db.execute('PRAGMA user_version').fetchone() != (1,) or db.execute('SELECT type,name,sql FROM sqlite_master LIMIT 2').fetchall() != [('table','policy',SCHEMA)]:
            raise ValueError('invalid backup policy schema')
        rows = db.execute('SELECT id,CASE WHEN length(body)<=? THEN body END FROM policy LIMIT 2', (LIMIT,)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str:
            raise ValueError('invalid backup policy record')
        policy = json.loads(rows[0][1])
        digest = reference(policy)
        if encode(policy) != rows[0][1]:
            raise ValueError('noncanonical backup policy')
        result = external.complete(expected_pending, digest)
        db.commit()
        return dict(generation=result[0], reference=result[1], runtime_authorized=False)
    finally:
        db.close()
