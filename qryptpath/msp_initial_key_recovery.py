"""Offline recovery of the initial SQLCipher keyset, independent of Windows DPAPI.

A separately retained random 256-bit recovery key is required. No passwords,
automatic restoration, rollback protection or recovery of database contents.
Restore admission is restricted to a still-initial workspace.
"""
import os
from .msp_empty_state import private_root, exclusive_write, keys_check, verify_initial
from .msp_audit_archive import ordinary, parent_check
from .msp_initial_key_custody import load, NAME, MAGIC, PAYLOAD
from .msp_windows_dpapi import transform
from .msp_backup_crypto import encrypt, decrypt

RECOVERY_NAME = "initial-keyset-recovery.qpb"
CONTEXT = b"QryptPath/MSP/initial-keyset-recovery/v1"
LIMIT = 512

def distinct_roots(*roots):
    result = tuple(private_root(root) for root in roots)
    for i, a in enumerate(result):
        for b in result[i+1:]:
            if a == b or a in b.parents or b in a.parents or os.path.samefile(a,b):
                raise ValueError("separate non-nested private directories required")
    return result

def check_recovery_key(key, keys):
    keys_check(keys)
    if type(key) is not bytes or len(key) != 32 or key in keys:
        raise ValueError("independent 32-byte recovery key required")

def read_recovery(root, recovery_key):
    root = private_root(root)
    path = ordinary(root / RECOVERY_NAME)
    parent_check(path)
    with path.open("rb") as stream:
        raw = stream.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("recovery envelope size refused")
    payload = decrypt(raw, recovery_key, CONTEXT)
    if not payload.startswith(PAYLOAD) or len(payload) != len(PAYLOAD) + 96:
        raise ValueError("recovery keyset role layout refused")
    data = payload[len(PAYLOAD):]
    keys = (data[:32], data[32:64], data[64:])
    check_recovery_key(recovery_key, keys)
    return keys

def export_recovery(vault, destination, recovery_key, *, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit recovery export authorization required")
    vault, destination = distinct_roots(vault, destination)
    if any(destination.iterdir()):
        raise FileExistsError("empty recovery directory required")
    keys = load(vault)
    check_recovery_key(recovery_key, keys)
    raw = encrypt(PAYLOAD + b"".join(keys), recovery_key, CONTEXT)
    exclusive_write(destination / RECOVERY_NAME, raw)
    if read_recovery(destination, recovery_key) != keys:
        raise ValueError("recovery readback refused")

def restore_initial(recovery, destination, state, recovery_key, admin, *, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit initial recovery authorization required")
    if os.name != "nt":
        raise ValueError("Windows DPAPI required for destination")
    recovery, destination, state = distinct_roots(recovery, destination, state)
    if any(destination.iterdir()):
        raise FileExistsError("empty destination key directory required")
    keys = read_recovery(recovery, recovery_key)
    # Admit only the exact initial-state receipt and empty encrypted stores.
    # The historical receipt is not an external anti-rollback witness.
    report = verify_initial(state, *keys, admin)
    envelope = MAGIC + transform(PAYLOAD + b"".join(keys), True)
    exclusive_write(destination / NAME, envelope)
    if load(destination) != keys:
        raise ValueError("restored keyset readback refused")
    return report
