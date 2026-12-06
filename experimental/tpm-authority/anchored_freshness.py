"""R10.5a: read-only independent authority bound to native simulator history.
Trusted exclusive administration, independent simulator state and keys required.
No coordinated writes, SQLCipher mutation admission or automatic recovery.
"""
from contextlib import closing
from external_freshness import Checkpoint, require_fresh
from persistent_freshness import Authority
from tpm_recoverable_nv import RecoverableAnchor


class AnchoredReader:
    def __init__(self, store, anchor):
        if type(store) is not Authority or type(anchor) is not RecoverableAnchor:
            raise ValueError('exact authority and recoverable simulator required')
        if store.identity != anchor.identity:
            raise PermissionError('authority identity mismatch')
        self.store = store
        self.anchor = anchor

    def read_latest(self, identity):
        if identity != self.store.identity:
            raise PermissionError('wrong identity')
        # Match the entire bounded SQL history to the NV-validated history.
        # Exclusive anchor lock and a single SQLite snapshot, not a write protocol.
        with self.anchor.locked():
            rows, _ = self.anchor.validate()
            with closing(self.store._connect('ro')) as db:
                db.execute('BEGIN')
                latest = self.store._latest(db)
                stored = db.execute('SELECT digest FROM history ORDER BY sequence LIMIT 257').fetchall()
                if [row[0] for row in stored] != rows:
                    raise PermissionError('authority history mismatch')
                return require_fresh(latest, Checkpoint(identity, len(rows)-1, rows[-1]))
