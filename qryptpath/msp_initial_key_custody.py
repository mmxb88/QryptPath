"""Current-user DPAPI custody candidate for three independent initial-state keys.

The caller provisions a separate private directory with reviewed Windows ACLs.
No service identity, machine fallback, independent recovery or TPM guarantee.
"""
import os
import secrets
from pathlib import Path

from .msp_empty_state import keys_check, private_root, exclusive_write
from .msp_audit_archive import ordinary, parent_check
from .msp_windows_dpapi import transform, MAX_ENVELOPE

MAGIC = b"QRYPTPATH-MSP-KEYSET-DPAPI-1\0"
PAYLOAD = b"workspace|registry|audit\0"
NAME = "initial-keys.dpapi"

def load(root):
    root = private_root(root)
    path = ordinary(root / NAME)
    parent_check(path)
    with path.open("rb") as stream:
        raw = stream.read(len(MAGIC) + MAX_ENVELOPE + 1)
    if not raw.startswith(MAGIC) or not len(MAGIC) < len(raw) <= len(MAGIC) + MAX_ENVELOPE:
        raise ValueError("DPAPI keyset envelope required")
    data = transform(raw[len(MAGIC):], False)
    if not data.startswith(PAYLOAD) or len(data) != len(PAYLOAD) + 96:
        raise ValueError("DPAPI keyset role layout refused")
    data = data[len(PAYLOAD):]
    keys = (data[:32], data[32:64], data[64:])
    keys_check(keys)
    return keys

def create(root, *, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit key custody authorization required")
    if os.name != "nt":
        raise ValueError("Windows DPAPI required")
    root = private_root(root)
    if any(root.iterdir()):
        raise FileExistsError("empty separate key directory required")
    keys = tuple(secrets.token_bytes(32) for _ in range(3))
    keys_check(keys)
    envelope = MAGIC + transform(PAYLOAD + b"".join(keys), True)
    # Preserve an interrupted or failed write, never retry or overwrite.
    exclusive_write(root / NAME, envelope)
    if load(root) != keys:
        raise ValueError("keyset readback refused")
    return keys
