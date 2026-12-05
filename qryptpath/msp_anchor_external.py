"""External CAS contract for sealed intent stores; no local trust-root backend."""
import hmac
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from .msp_approval import _key
from .msp_anchor_sealed import SealedIntentStore, seal
from .msp_witness import HEX


def _mac(db, key):
    if db.execute('PRAGMA user_version').fetchone() != (4,):
        raise ValueError('unsupported sealed intent schema')
    rows = db.execute('SELECT id,mac FROM anchor_seal LIMIT 2').fetchall()
    actual = seal(db, key)
    if len(rows) != 1 or rows[0][0] != 1 or not isinstance(rows[0][1], str) or not hmac.compare_digest(rows[0][1], actual):
        raise ValueError('intent store integrity mismatch')
    return actual


def _ready(external, actual):
    # The service is provisioned out of band, durable and linearizable.
    generation, mac, pending = external.read()
    if type(generation) is not int or generation < 0 or type(mac) is not str or not HEX.fullmatch(mac) or type(pending) is not bool:
        raise ValueError('invalid external reference')
    if pending or not hmac.compare_digest(mac, actual):
        raise PermissionError('external reference blocked')
    return generation, mac, False


class ExternallyGuardedIntent(SealedIntentStore):
    """Trusted external service contract: read(), claim(expected), finish(claim,new_mac).

    claim atomically CASes READY to PENDING and returns an opaque claim.
    finish atomically advances the generation, sets the MAC and clears PENDING.
    Both must reject stale claims; pending must survive crashes and restarts.
    No automatic clearing or recovery after ambiguous outcomes is permitted.
    """
    def __init__(self, path, intent_key, anchor_key, external):
        self.external = external
        super().__init__(path, intent_key, anchor_key)

    @classmethod
    def initialize(cls, *args, **kwargs):
        raise ValueError('provision external reference independently')

    def status(self):
        db = sqlite3.connect(self.path.as_uri()+'?mode=ro', uri=True, isolation_level=None, timeout=10)
        try:
            db.execute('PRAGMA query_only=ON')
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('BEGIN')
            expected = _ready(self.external, _mac(db, self._anchor_key))
            ref, pending, phase = self._current(db)
            if self.external.read() != expected:
                raise PermissionError('external reference changed')
            return dict(reference=ref, pending=pending, phase=phase, runtime_authorized=False)
        finally:
            db.close()

    @contextmanager
    def _transaction(self):
        # Claim before any mutation, including a separate registry commit.
        # Errors after claim intentionally leave the external service blocked.
        with super()._transaction() as db:
            actual = _mac(db, self._anchor_key)
            claim = self.external.claim(_ready(self.external, actual))
            yield db
            successor = seal(db, self._anchor_key)
        # Only acknowledge after SQLite commit. Failure stays ambiguous/blocked
        # unless the external service already committed the exact successor.
        self.external.finish(claim, successor)
