"""Explicit Windows laboratory transfer recovery, not a production custody protocol.

Transfer only the encrypted, standalone .qpi through the authorized channel.
Its separately issued random key must stay outside that channel and is never
written here. Destination creates independent DPAPI-wrapped local material.
No backup is an attestation: a holder of the transfer key can construct an
artifact, and there is no independent freshness or rollback authority.
"""
import os
import secrets

from .quality_cipher_index_04 import wrap_dpapi
from .windows_recovery_ux05 import _authorize, _path, backup, restore


def _new_key():
    return secrets.token_bytes(32)


def _laboratory(review, grant, consent, laboratory):
    if laboratory is not True:
        raise PermissionError("portable recovery is closed outside the explicit laboratory")
    _authorize(review, grant, consent)


def _require_key(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("portable recovery requires an exact 32-byte binary key")


def export_portable(review, grant, name, *, consent=False, laboratory=False):
    """Return (receipt, random transfer key); no automatic transfer or escrow."""
    _laboratory(review, grant, consent, laboratory)
    recovery_key = _new_key()
    _require_key(recovery_key)
    # Reuse native SQLCipher export, path pins, integrity/history check and
    # no-replace publication. This DPAPI blob stays on the source process.
    transient = wrap_dpapi(recovery_key, grant.tenant, authorized=True)
    result = backup(review, grant, name, wrapped_key=transient, consent=True)
    return result, recovery_key


def restore_portable(review, grant, artifact_name, name, *, recovery_key,
                     consent=False, laboratory=False):
    """Return (receipt, destination-only DPAPI blob); never change the active index."""
    _laboratory(review, grant, consent, laboratory)
    _require_key(recovery_key)
    artifact = _path(review, artifact_name)
    if any(os.path.lexists(str(artifact) + suffix) for suffix in ("-wal", "-shm", "-journal")):
        raise ValueError("portable artifact must not contain SQLite sidecars")
    local_key = _new_key()
    _require_key(local_key)
    if secrets.compare_digest(recovery_key, local_key):
        # No aliasing of transfer and destination keys, even on generator fault.
        raise RuntimeError("fresh independent destination key unavailable")
    local_wrapped = wrap_dpapi(local_key, grant.tenant, authorized=True)
    transient = wrap_dpapi(recovery_key, grant.tenant, authorized=True)
    result = restore(review, grant, artifact_name, name, source_wrapped_key=transient,
                     wrapped_key=local_wrapped, consent=True)
    return result, local_wrapped
