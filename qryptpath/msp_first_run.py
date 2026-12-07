"""First-run provisioning for the local synthetic MSP profile, not an SCM installer."""
import os
import secrets
from .core import identifier
from .msp_access import password_bytes
from .msp_empty_state import initialize, verify_initial, exclusive_write
from .msp_initial_key_custody import create, load
from .msp_initial_key_recovery import distinct_roots, export_recovery, read_recovery
from .msp_audit_archive import ordinary, parent_check

RECOVERY_KEY_NAME = "recovery.key"

def provision(state, vault, recovery, key_directory, administrator, password, *,
              confirmed=False, synthetic=False, private_acl_confirmed=False):
    if confirmed is not True or synthetic is not True or private_acl_confirmed is not True:
        raise PermissionError("explicit provisioning confirmations required")
    if os.name != "nt":
        raise ValueError("Windows required")
    identifier(administrator)
    password_bytes(password)
    state,vault,recovery,key_directory = distinct_roots(state,vault,recovery,key_directory)
    if any(any(p.iterdir()) for p in (state,vault,recovery,key_directory)):
        raise FileExistsError("four empty private directories required")
    # Preserve every partial output on failure. Never auto-resume.
    keys = create(vault, authorized=True)
    recovery_key = secrets.token_bytes(32)
    if recovery_key in keys:
        raise ValueError("independent recovery key required")
    path = key_directory / RECOVERY_KEY_NAME
    exclusive_write(path,recovery_key)
    path = ordinary(path)
    parent_check(path)
    with path.open("rb") as stream:
        if stream.read(33) != recovery_key:
            raise ValueError("recovery key readback refused")
    export_recovery(vault,recovery,recovery_key,authorized=True)
    if read_recovery(recovery,recovery_key) != keys or load(vault) != keys:
        raise ValueError("key custody readback refused")
    report = initialize(state,*keys,administrator,password,authorized=True)
    if verify_initial(state,*load(vault),administrator) != report:
        raise ValueError("initial state readback refused")
    return dict(complete=True, tenants=0, revisions=0, audit_events=0,
                recovery_verified=True, service_started=False, production_authorized=False)
