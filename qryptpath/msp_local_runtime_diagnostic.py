"""Explicit isolated runtime diagnostic; never accepts user paths or credentials."""
import json
import secrets
import tempfile
from pathlib import Path
from .msp_first_run import provision, RECOVERY_KEY_NAME
from .msp_local_receipt_client import LocalClient
from .msp_active_portfolio_recovery import backup_active, restore_active, verify_receipted_state
from .msp_initial_key_custody import load

def require(condition):
    if not condition:
        raise ValueError("runtime diagnostic failed")

def run():
    with tempfile.TemporaryDirectory(prefix="qryptpath-runtime-") as tmp:
        root=Path(tmp).absolute()
        state,vault,recovery,keydir,newvault=(root/n for n in ("state","vault","recovery","key","restored-vault"))
        for p in (state,vault,recovery,keydir,newvault):
            p.mkdir()
        password=secrets.token_urlsafe(32)
        flags=dict(offline=True,synthetic=True,private_acl_confirmed=True)
        result=provision(state,vault,recovery,keydir,"diagnostic-owner",password,
                         confirmed=True,synthetic=True,private_acl_confirmed=True)
        require(result["complete"] is True and result["recovery_verified"] is True)
        inventory=root/"inventory.json"
        inventory.write_text(json.dumps({"tenant":"diagnostic","assets":[
            {"id":"ca","role":"signature","algorithm":"RSA","duration_months":8,
             "confidentiality_months":None,"criticality":5,"depends_on":[],"evidence":"synthetic-ca"}
        ]}),encoding="utf-8")
        client=LocalClient(state,vault,**flags)
        try:
            require(client.login("diagnostic-owner",password)==[])
            require(client.commit_import(client.prepare_tenant("diagnostic",inventory,[60,180]))==1)
            require(client.read("diagnostic")["analysis"]["tenant"]=="diagnostic")
            client.logout()
        finally:client.close()
        recovery_key=(keydir/RECOVERY_KEY_NAME).read_bytes()
        proof=backup_active(state,vault,recovery,root/"backup",recovery_key,offline=True)
        require(proof["receipt_count"]==1)
        restored=restore_active(root/"backup",recovery,root/"restored",newvault,recovery_key,offline=True)
        require(restored["receipt_count"]==1 and restored["audit_head"]==proof["audit_head"])
        client=LocalClient(root/"restored",newvault,**flags)
        try:
            require(client.login("diagnostic-owner",password)==["diagnostic"])
            require(client.commit_import(client.prepare_import("diagnostic",inventory,[60,180]))==2)
            client.logout()
        finally:client.close()
        proof=verify_receipted_state(root/"restored",load(newvault))
        require(proof["receipt_count"]==2)
    return dict(schema="qryptpath-runtime-diagnostic-1",complete=True,
                synthetic_only=True,restored_revisions=2,temporary_directory_removed=True,
                service_started=False,production_authorized=False)
