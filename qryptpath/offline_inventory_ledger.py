"""Encrypted, transactional local ledger for scope-bound bundle observations."""
from contextlib import closing
from datetime import datetime, timezone
import json
import os
import re
import sqlite3

from .offline_inventory_scope import compare_scoped


def publish(db, snapshot, *, key, authorized=False):
    """Keep incomplete events without rotating the last complete generation."""
    if authorized is not True:
        raise PermissionError("explicit inventory authorization required")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("protected ledger key required")
    aes = AESGCM(key)
    scope = snapshot.get("scope_id")
    if not isinstance(scope, str) or re.fullmatch("[0-9a-f]{64}", scope) is None:
        raise ValueError("scope-bound snapshot required")
    evidence = snapshot["evidence"]
    observed = datetime.now(timezone.utc).isoformat()
    complete = evidence.get("complete") is True
    state = "complete" if complete else "incomplete"
    rows = evidence.get("rows")
    if not isinstance(rows, list) or len(rows) > 4096:
        raise ValueError("bounded inventory rows required")
    if complete and (not rows or any(not isinstance(r, dict) or r.get("status") != "parsed" for r in rows)):
        raise ValueError("cannot promote incomplete evidence")
    with closing(sqlite3.connect(db, timeout=2)) as con:
        con.execute("PRAGMA synchronous=FULL")
        with con:
            con.execute("BEGIN IMMEDIATE")
            con.execute("CREATE TABLE IF NOT EXISTS head (scope TEXT PRIMARY KEY, generation INTEGER NOT NULL, cipher BLOB NOT NULL)")
            con.execute("CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, scope TEXT NOT NULL, generation INTEGER NOT NULL, observed TEXT NOT NULL, state TEXT NOT NULL, added INTEGER, not_reobserved INTEGER)")
            row = con.execute("SELECT generation,cipher FROM head WHERE scope=?", (scope,)).fetchone()
            generation = row[0] if row else 0
            added = missing = None
            def aad(g):
                return f"qryptpath-ledger-r2:{scope}:{g}".encode("ascii")
            if complete:
                if row:
                    nonce, cipher = row[1][:12], row[1][12:]
                    prior = json.loads(aes.decrypt(nonce, cipher, aad(generation)))
                    diff = compare_scoped(prior, snapshot)
                    added, missing = diff["added"], diff["not_reobserved"]
                generation += 1
                nonce = os.urandom(12)
                plain = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
                if len(plain) > 4_000_000:
                    raise ValueError("snapshot too large")
                sealed = nonce + aes.encrypt(nonce, plain, aad(generation))
                con.execute("INSERT INTO head(scope,generation,cipher) VALUES(?,?,?) ON CONFLICT(scope) DO UPDATE SET generation=excluded.generation,cipher=excluded.cipher", (scope,generation,sealed))
            con.execute("INSERT INTO history(scope,generation,observed,state,added,not_reobserved) VALUES(?,?,?,?,?,?)", (scope,generation,observed,state,added,missing))
    return {"state":state,"generation":generation,"added":added,"not_reobserved":missing,"deletion_verified":False}
