"""Read-only backup policy diagnosis; never authorize pending-state recovery."""
import json
import sqlite3
from pathlib import Path
from .msp_backup_registry import SCHEMA, LIMIT
from .msp_backup_keys import reference
from .msp_sqlite import encode, MAX_REV
from .msp_witness import HEX


def _external(external):
    value = external.read()
    if (type(value) is not tuple or len(value) != 3
            or type(value[0]) is not int or not 0 <= value[0] <= MAX_REV
            or type(value[1]) is not str or not HEX.fullmatch(value[1])
            or type(value[2]) is not bool):
        raise ValueError('invalid external reference')
    return value


def diagnose(path, external):
    """Report observed relation, not proof of ancestry or recovery permission."""
    before = _external(external)
    db = sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True, isolation_level=None, timeout=10)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if db.execute('PRAGMA user_version').fetchone() != (1,) or db.execute('SELECT type,name,sql FROM sqlite_master LIMIT 2').fetchall() != [('table','policy',SCHEMA)]:
            raise ValueError('invalid backup policy schema')
        rows = db.execute('SELECT id,CASE WHEN length(body)<=? THEN body END FROM policy LIMIT 2', (LIMIT,)).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not str:
            raise ValueError('invalid backup policy record')
        body = rows[0][1]
        policy = json.loads(body)
        local = reference(policy)
        if encode(policy) != body:
            raise ValueError('noncanonical backup policy')
        after = _external(external)
        if before != after:
            raise PermissionError('external reference changed during diagnosis')
        same = local == before[1]
        status = ('pending_same' if same else 'pending_different') if before[2] else ('ready_match' if same else 'ready_mismatch')
        return dict(status=status, generation=before[0], local_reference=local,
                    external_reference=before[1], recovery_authorized=False,
                    runtime_authorized=False)
    finally:
        db.close()
