"""Bounded local summaries, stored only through an admitted Windows review.

The comparison is about observable source counters, not unique assets, removals,
active use, known vulnerabilities, or authenticated elapsed time.
"""
from datetime import datetime, timezone
import json
import re

SCHEMA = "qryptpath-local-crypto-inventory-ux02"
_BASE = frozenset({
    ("certificate", "current_user_ca"),
    ("certificate", "local_machine_root"),
    ("library", "windows_system_files"),
})
_ALL = _BASE | {
    ("application", "windows_installed_apps"),
    ("loaded_library", "qryptpath_process_modules"),
    ("configuration", "windows_runtime_configuration"),
}
_STATES = {"observed", "unknown", "missing", "unsupported", "refused"}
_DDL = ("CREATE TABLE ux04_scan_summary_v1 ("
        "sequence INTEGER PRIMARY KEY CHECK(sequence>0), "
        "created_utc TEXT NOT NULL CHECK(length(created_utc)=20), "
        "coverage TEXT NOT NULL CHECK(length(coverage)<=1024))")
_CLOCK = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:00Z")
_MAX_COUNT = 65536
MAX_RETAINED = 24
_POLICY = ("CREATE TABLE ux04_retention_v1 ("
           "singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
           "keep INTEGER NOT NULL CHECK(keep BETWEEN 2 AND 24))")

def _retention(db):
    sql=db.execute("SELECT sql FROM main.sqlite_master WHERE name=? COLLATE NOCASE",
                   ("ux04_retention_v1",)).fetchall()
    if not sql:
        return 2
    if sql!=[(_POLICY,)]:
        raise ValueError("unrecognized retention schema")
    rows=db.execute("SELECT singleton,keep FROM main.ux04_retention_v1").fetchall()
    if len(rows)!=1 or rows[0][0]!=1 or type(rows[0][1]) is not int or not 2<=rows[0][1]<=MAX_RETAINED:
        raise ValueError("invalid retention policy")
    return rows[0][1]

def _prune(db, keep):
    db.execute("DELETE FROM main.ux04_scan_summary_v1 WHERE sequence NOT IN ("
               "SELECT sequence FROM main.ux04_scan_summary_v1 ORDER BY sequence DESC LIMIT ?)",(keep,))



def _coverage(rows):
    if type(rows) is not list or len(rows) not in (len(_BASE), len(_ALL)):
        raise ValueError("invalid scan coverage")
    result = {}
    for row in rows:
        if type(row) is not dict or set(row) != {"kind", "scope", "status", "count"}:
            raise ValueError("invalid scan coverage")
        kind, scope, state, count = (row[k] for k in ("kind", "scope", "status", "count"))
        if (type(kind) is not str or type(scope) is not str or type(state) is not str
                or (kind, scope) not in _ALL or (kind, scope) in result or state not in _STATES
                or (count is not None and (type(count) is not int or not 0 <= count <= _MAX_COUNT))
                or (state == "observed" and count is None)):
            raise ValueError("invalid scan coverage")
        result[kind, scope] = {"kind": kind, "scope": scope, "status": state,
                               "count": count if state == "observed" else None}
    if result.keys() != _BASE and result.keys() != _ALL:
        raise ValueError("invalid scan coverage")
    return [result[key] for key in sorted(result)]


def _incoming(inventory):
    if type(inventory) is not dict or inventory.get("schema") != SCHEMA:
        raise ValueError("unsupported scan summary source")
    # Do not inspect, copy or serialize other fields (observations, labels, etc.).
    return _coverage(inventory.get("coverage"))


def _present(db):
    sql = db.execute("SELECT sql FROM main.sqlite_master WHERE name=? COLLATE NOCASE",
                     ("ux04_scan_summary_v1",)).fetchall()
    if not sql:
        return False
    if sql != [(_DDL,)]:
        raise ValueError("unrecognized scan history schema")
    return True


def _read(db):
    keep = _retention(db)
    snapshots = []
    for seq, when, raw in db.execute(
        "SELECT sequence, created_utc, coverage FROM main.ux04_scan_summary_v1 "
        "ORDER BY sequence DESC LIMIT ?", (keep+1,)
    ):
        if (type(seq) is not int or seq <= 0 or type(when) is not str or not _CLOCK.fullmatch(when)
                or type(raw) is not str or len(raw) > 1024):
            raise ValueError("invalid stored scan summary")
        datetime.strptime(when, "%Y-%m-%dT%H:%M:%SZ")
        coverage = _coverage(json.loads(raw))
        if _encode(coverage) != raw:
            raise ValueError("invalid stored scan summary")
        snapshots.append({"sequence": seq, "created_utc": when, "coverage": coverage})
    if len(snapshots) > keep:
        raise ValueError("scan history retention violated")
    return snapshots


def _encode(rows):
    return json.dumps(rows, separators=(",", ":"), sort_keys=True, ensure_ascii=True)


def _compare(snapshots):
    changes = []
    if len(snapshots) >= 2:
        current, prior = ({(c["kind"], c["scope"]): c["count"] for c in s["coverage"]}
                          for s in snapshots[:2])
        for kind, scope in sorted(current.keys() | prior.keys()):
            old, new = prior.get((kind, scope)), current.get((kind, scope))
            state = ("unknown" if new is None or old is None else "increased" if new > old
                     else "decreased" if new < old else "unchanged")
            changes.append(dict(kind=kind, scope=scope, status=state,
                                before=old if state != "unknown" else None,
                                after=new if state != "unknown" else None))
    return {"snapshots": snapshots, "changes": changes}


class ScanSummaryReview:
    """Private mixin for the type-checked WindowsRevocableReview adapter."""

    def _summary_access(self, grant):
        self._check(grant)
        if self.index.attest_storage() is not True:
            raise PermissionError("authenticated storage required")
        self._check(grant)
        return self.index.db

    def _summary_transaction(self, grant, operation, *, write):
        self._check(grant)
        if write and grant.role != "admin":
            raise PermissionError("scan history writes require admin scope")
        db = self._summary_access(grant)
        if db.in_transaction:
            raise RuntimeError("scan history requires its own transaction")
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        try:
            # Existing per-index tenant authentication, checked again in the
            # transaction; grant authority stays in the existing review backend.
            if db.execute("SELECT value FROM main.meta WHERE name='tenant'").fetchall() != [
                (grant.tenant,)
            ]:
                raise PermissionError("scan history tenant mismatch")
            self._check(grant)
            result = operation(db)
            self._check(grant)
            db.commit()
        except BaseException:
            # A failed scope check may already have closed the connection,
            # which rolls back its transaction.
            if self.index.db is db:
                db.rollback()
            raise
        self._check(grant)
        return result

    def initialize_scan_history(self, grant, *, consent=False):
        if consent is not True:
            raise PermissionError("explicit scan history consent required")

        def initialize(db):
            if not _present(db):
                db.execute(_DDL)

        return self._summary_transaction(grant, initialize, write=True)

    def scan_summary_history(self, grant):
        return self._summary_transaction(
            grant, lambda db: _compare(_read(db) if _present(db) else []), write=False
        )

    def scan_history_retention(self,grant):
        return self._summary_transaction(grant,_retention,write=False)

    def set_scan_history_retention(self,grant,keep,*,consent=False):
        if consent is not True:
            raise PermissionError("explicit retention consent required")
        if type(keep) is not int or not 2<=keep<=MAX_RETAINED:
            raise ValueError("retention must be 2–24 reports")
        def set_policy(db):
            current=_retention(db)
            if current==keep:
                return keep
            if not _present(db):
                raise PermissionError("scan history is not initialized")
            _read(db)
            if not db.execute("SELECT name FROM main.sqlite_master WHERE name=?",("ux04_retention_v1",)).fetchone():
                db.execute(_POLICY)
            db.execute("INSERT INTO main.ux04_retention_v1 VALUES (1,?) "
                       "ON CONFLICT(singleton) DO UPDATE SET keep=excluded.keep",(keep,))
            if keep<current:
                _prune(db,keep)
                from .asset_history_consol04 import prune_to_retention
                prune_to_retention(db,keep)
            _read(db)
            return keep
        return self._summary_transaction(grant,set_policy,write=True)

    def save_scan_summary(self, grant, inventory, *, consent=False):
        if consent is not True:
            raise PermissionError("explicit scan history consent required")
        self._check(grant)
        raw = _encode(_incoming(inventory))

        def save(db):
            if not _present(db):
                raise PermissionError("scan history is not initialized")
            snapshots = _read(db)
            sequence = snapshots[0]["sequence"] + 1 if snapshots else 1
            when = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:00Z")
            db.execute("INSERT INTO main.ux04_scan_summary_v1 VALUES (?,?,?)", (sequence, when, raw))
            _prune(db,_retention(db))
            return _compare(_read(db))

        return self._summary_transaction(grant, save, write=True)
