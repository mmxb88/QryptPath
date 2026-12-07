"""Explicit offline administrative adapter for active portfolio recovery."""
import os
from pathlib import Path
from .msp_active_portfolio_recovery import backup_active, restore_active, new_target
from .msp_initial_key_recovery import distinct_roots
from .msp_empty_state import private_root
from .msp_audit_archive import ordinary, parent_check

def execute(operation, source, destination, vault, recovery, recovery_key, *,
            confirmed=False, synthetic=False, private_acl_confirmed=False):
    if confirmed is not True or synthetic is not True or private_acl_confirmed is not True:
        raise PermissionError("offline, synthetic and private ACL confirmations required")
    if os.name != "nt" or operation not in ("backup","restore"):
        raise ValueError("Windows backup or restore required")
    source,vault,recovery = distinct_roots(source,vault,recovery)
    destination = new_target(destination,source,vault,recovery)
    key_path = Path(recovery_key)
    if not key_path.is_absolute() or '..' in key_path.parts:
        raise ValueError("absolute key path required")
    key_root = private_root(key_path.parent)
    distinct_roots(source,vault,recovery,key_root)
    if destination == key_root or destination in key_root.parents or key_root in destination.parents:
        raise ValueError("separate key directory required")
    key_path = ordinary(key_path)
    parent_check(key_path)
    with key_path.open("rb") as stream:
        key = stream.read(33)
    if len(key) != 32:
        raise ValueError("independent 32-byte binary recovery key required")
    if operation == "backup":
        result = backup_active(source,vault,recovery,destination,key,offline=True)
    else:
        result = restore_active(source,recovery,destination,vault,key,offline=True)
    return dict(complete=True, snapshots=result["snapshots"], audit_events=result["audit_events"],
                receipt_count=result["receipt_count"], external_freshness_verified=False,
                service_started=False)
