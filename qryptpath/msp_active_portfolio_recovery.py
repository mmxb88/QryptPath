"""Offline first-generation receipted portfolio backup/recovery candidate.

Trusted caller must exclude every writer and provision private ACLs. Restores
only to new paths; partial output is preserved, never automatically retried.
The authenticated backup is not an independent freshness witness.
"""
import hmac
import os
from pathlib import Path
from .msp_coordinated_backup import NAMES, backup, restore, validate, verified_manifest, absent_sidecars
from .msp_initial_key_recovery import distinct_roots, read_recovery, check_recovery_key
from .msp_initial_key_custody import load, NAME, MAGIC, PAYLOAD
from .msp_empty_state import exclusive_write, private_root
from .msp_windows_dpapi import transform
from .msp_save_receipts import ReceiptWorkspace
from .msp_service_audit import AuditJournal
from .msp_workspace_backup import MAX_ROWS

def mapping(keys):
    return dict(zip(NAMES, keys))

def manifest_key(recovery_key):
    return hmac.digest(recovery_key, b"QryptPath/MSP/active-portfolio-manifest/v1", "sha256")

def new_target(path, *roots):
    p = Path(path)
    if not p.is_absolute() or '..' in p.parts or os.path.lexists(p):
        raise ValueError("new absolute destination required")
    parent = p.parent
    # Parent need not be distinct from siblings, but must be ordinary/private.
    private_root(parent)
    for root in roots:
        if p == root or p in root.parents or root in p.parents:
            raise ValueError("separate non-nested destination required")
    return p

def verify_receipted_state(root, keys):
    root = private_root(root)
    mapped = mapping(keys)
    proof = validate(root, mapped)
    w = ReceiptWorkspace(root / NAMES[0], keys[0])
    j = AuditJournal(root / NAMES[2], keys[2])
    with j.connection() as db:
        db.execute("BEGIN")
        valid, count, pending, head = j._scan(db)
        if not valid or pending:
            raise ValueError("resolved authenticated audit required")
        rows = db.execute("SELECT correlation,state,mac FROM audit WHERE operation='save-receipt-v1' ORDER BY seq")
        intents, committed = {}, {}
        for correlation, state, mac in rows:
            if state == "intent":
                if correlation in intents:
                    raise ValueError("duplicate receipt intent")
                intents[correlation] = mac.hex()
            elif state in ("success", "recovered-commit"):
                if correlation not in intents or correlation in committed:
                    raise ValueError("unmatched receipt completion")
                committed[correlation] = intents[correlation]
    if len(committed) != proof["snapshots"] or len(committed) > MAX_ROWS:
        raise ValueError("receipt coverage mismatch")
    with w.connection() as db:
        db.execute("BEGIN")
        rows = db.execute("SELECT correlation,audit_binding FROM save_receipts_v1 LIMIT ?", (MAX_ROWS+1,)).fetchall()
        if len(rows) != len(committed) or dict(rows) != committed:
            raise ValueError("receipt audit binding mismatch")
        for correlation, binding in rows:
            if w._receipt(db, correlation, binding) is None:
                raise ValueError("receipt snapshot missing")
    absent_sidecars(root)
    return dict(proof, receipt_count=len(committed), audit_head=head.hex())

def backup_active(state, vault, recovery, destination, recovery_key, *, offline=False):
    if offline is not True:
        raise PermissionError("explicit offline authorization required")
    state, vault, recovery = distinct_roots(state, vault, recovery)
    target = new_target(destination, state, vault, recovery)
    keys = load(vault)
    check_recovery_key(recovery_key, keys)
    if read_recovery(recovery, recovery_key) != keys:
        raise ValueError("recovery envelope does not match active keys")
    proof = verify_receipted_state(state, keys)
    m = backup(state, target, mapping(keys), manifest_key(recovery_key), offline=True)
    if verify_receipted_state(target, keys) != proof or verify_receipted_state(state, keys) != proof:
        raise ValueError("receipt continuity refused")
    return dict(backup_id=m["backup_id"], **proof, external_freshness_verified=False)

def restore_active(archive, recovery, destination, new_vault, recovery_key, *, offline=False):
    if offline is not True:
        raise PermissionError("explicit offline authorization required")
    if os.name != "nt":
        raise ValueError("Windows DPAPI required for destination")
    archive, recovery, new_vault = distinct_roots(archive, recovery, new_vault)
    target = new_target(destination, archive, recovery, new_vault)
    if any(new_vault.iterdir()):
        raise FileExistsError("empty new vault required")
    keys = read_recovery(recovery, recovery_key)
    mk = manifest_key(recovery_key)
    verified_manifest(archive, mk)
    proof = verify_receipted_state(archive, keys)
    result = restore(archive, target, mapping(keys), mk, offline=True)
    if verify_receipted_state(target, keys) != proof:
        raise ValueError("restored receipt continuity refused")
    exclusive_write(new_vault / NAME, MAGIC + transform(PAYLOAD + b"".join(keys), True))
    if load(new_vault) != keys:
        raise ValueError("new vault readback refused")
    return dict(result, receipt_count=proof["receipt_count"], audit_head=proof["audit_head"])
