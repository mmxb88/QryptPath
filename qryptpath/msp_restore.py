"""Read-only admission of a sealed snapshot against a trusted external checkpoint."""
import hmac
import sqlite3
from pathlib import Path
from .msp_sealed import seal
from .msp_sqlite import encode
from .msp_audit import CAPACITY


def inspect_snapshot(path, key, anchor=None):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('invalid checkpoint key')
    uri = Path(path).resolve().as_uri() + '?mode=ro'
    db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        return _inspect_connection(db, key, anchor)
    finally:
        db.close()



def _inspect_connection(db, key, anchor=None):
    """Inspect an already isolated, read-only connection."""
    if db.execute('PRAGMA user_version').fetchone() != (3,):
        raise ValueError('unsupported snapshot schema')
    rows = db.execute('SELECT id,mac FROM state_seal LIMIT 2').fetchall()
    actual = seal(db, key)
    if len(rows) != 1 or rows[0][0] != 1 or type(rows[0][1]) is not str or not hmac.compare_digest(actual, rows[0][1]):
        raise ValueError('snapshot integrity mismatch')
    instance, seq, head, highwater = db.execute('SELECT instance,seq,head,highwater FROM state WHERE id=1').fetchone()
    if type(seq) is not int or not 0 <= seq <= CAPACITY:
        raise ValueError('snapshot audit sequence')
    def mac(value):
        return hmac.digest(key, encode(value).encode(), 'sha256').hex()
    prev = mac(['genesis-v2',instance]); count = 0
    prefix = prev if anchor is not None and anchor['sequence'] == 0 else None
    for row in db.execute('SELECT seq,observed,event,outcome,actor,scope,mac FROM audit ORDER BY seq LIMIT ?', (CAPACITY+1,)):
        count += 1
        if row[0] != count or not hmac.compare_digest(mac(['entry-v2',instance,prev,*row[:-1]]),row[-1]):
            raise ValueError('snapshot audit integrity')
        prev = row[-1]
        if anchor is not None and count == anchor['sequence']: prefix = prev
    if count != seq or not hmac.compare_digest(prev,head):
        raise ValueError('snapshot audit head')
    result = dict(schema='qryptpath-checkpoint-v1', instance=instance, sequence=seq,
                  audit_head=head, highwater=highwater, state_mac=actual)
    if anchor is not None:
        if (anchor['instance'] != instance or anchor['sequence'] > seq or
                anchor['highwater'] > highwater or prefix != anchor['audit_head'] or
                (anchor['sequence'] == seq and anchor != result)):
            raise ValueError('snapshot not descended from checkpoint')
    return result

def qualify_snapshot(path, key, expected):
    """Expected must come from independently protected storage, not the candidate."""
    actual = inspect_snapshot(path, key)
    if type(expected) is not dict or set(expected) != set(actual) or any(type(expected[k]) is not type(v) for k,v in actual.items()):
        raise ValueError('invalid external checkpoint')
    if not hmac.compare_digest(encode(expected).encode(),encode(actual).encode()):
        raise ValueError('external checkpoint mismatch')
    return dict(checkpoint=actual, snapshot_integrity_verified=True,
                restore_executed=False, migration_ready=False, production_ready=False)
