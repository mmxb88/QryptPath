"""Bidirectional synthetic recovery compatibility across two real crypto runtimes.

Hosted Windows only, disposable data, no user input paths or credentials.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
OWNER="migration-fixture-owner"
PASSWORD="synthetic-compatibility-password-only"
FLAGS=dict(offline=True,synthetic=True,private_acl_confirmed=True)

def require(ok):
    if not ok:raise ValueError("cross-version recovery check failed")

def runtime(expected):
    import cryptography
    from cryptography.hazmat.backends.openssl.backend import backend
    require(cryptography.__version__==expected)
    print("CROSS_VERSION_RUNTIME",cryptography.__version__,backend.openssl_version_text(),flush=True)

def save(root,state,vault,revision):
    from qryptpath.msp_local_receipt_client import LocalClient
    c=LocalClient(state,vault,**FLAGS)
    try:
        require(c.login(OWNER,PASSWORD)==([] if revision==1 else ["compatibility"]))
        path=root/"inventory.json"
        draft=(c.prepare_tenant("compatibility",path,[60,180]) if revision==1
               else c.prepare_import("compatibility",path,[60,180]))
        require(c.commit_import(draft)==revision)
        require(c.read("compatibility")["analysis"]["tenant"]=="compatibility")
        c.logout()
    finally:c.close()

def stage(root,phase):
    from qryptpath.msp_first_run import provision,RECOVERY_KEY_NAME
    from qryptpath.msp_initial_key_recovery import export_recovery
    from qryptpath.msp_initial_key_custody import load
    from qryptpath.msp_active_portfolio_recovery import backup_active,restore_active,verify_receipted_state
    root=Path(root).absolute()
    require(root.name.startswith("qryptpath-cross-version-") and root.is_dir())
    def read_proof(name):
        return json.loads((root/name).read_text(encoding="utf-8"))
    def write_proof(name,proof):
        with (root/name).open("x",encoding="utf-8") as f:
            json.dump(dict(receipt_count=proof["receipt_count"],audit_head=proof["audit_head"]),f)
    def verify_restore(proof,prior):
        require(proof["receipt_count"]==prior["receipt_count"] and proof["audit_head"]==prior["audit_head"])
    if phase=="old-create":
        runtime("46.0.4")
        require(not any(root.iterdir()))
        for name in ("old-state","old-vault","old-envelope","key"): (root/name).mkdir()
        provision(root/"old-state",root/"old-vault",root/"old-envelope",root/"key",OWNER,PASSWORD,
                  confirmed=True,synthetic=True,private_acl_confirmed=True)
        (root/"inventory.json").write_text(json.dumps({"tenant":"compatibility","assets":[
            {"id":"ca","role":"signature","algorithm":"RSA","duration_months":8,
             "confidentiality_months":None,"criticality":5,"depends_on":[],"evidence":"fictional"}]}),encoding="utf-8")
        save(root,root/"old-state",root/"old-vault",1)
        key=(root/"key"/RECOVERY_KEY_NAME).read_bytes()
        proof=backup_active(root/"old-state",root/"old-vault",root/"old-envelope",root/"old-backup",key,offline=True)
        require(proof["receipt_count"]==1)
        write_proof("old-proof.json",proof)
    elif phase=="new-restore":
        runtime("51.0.1")
        key=(root/"key"/RECOVERY_KEY_NAME).read_bytes()
        for name in ("new-vault","new-envelope"):(root/name).mkdir()
        proof=restore_active(root/"old-backup",root/"old-envelope",root/"new-state",root/"new-vault",key,offline=True)
        verify_restore(proof,read_proof("old-proof.json"))
        save(root,root/"new-state",root/"new-vault",2)
        export_recovery(root/"new-vault",root/"new-envelope",key,authorized=True)
        proof=backup_active(root/"new-state",root/"new-vault",root/"new-envelope",root/"new-backup",key,offline=True)
        require(proof["receipt_count"]==2)
        write_proof("new-proof.json",proof)
        print("CROSS_VERSION_UPGRADE_OK revisions=2",flush=True)
    elif phase=="old-restore":
        runtime("46.0.4")
        key=(root/"key"/RECOVERY_KEY_NAME).read_bytes()
        (root/"return-vault").mkdir()
        proof=restore_active(root/"new-backup",root/"new-envelope",root/"return-state",root/"return-vault",key,offline=True)
        verify_restore(proof,read_proof("new-proof.json"))
        save(root,root/"return-state",root/"return-vault",3)
        require(verify_receipted_state(root/"return-state",load(root/"return-vault"))["receipt_count"]==3)
        require(verify_receipted_state(root/"old-state",load(root/"old-vault"))["receipt_count"]==1)
        print("CROSS_VERSION_DOWNGRADE_OK revisions=3 original_preserved=true",flush=True)
    else:raise ValueError("unknown phase")

def main(old,new):
    with tempfile.TemporaryDirectory(prefix="qryptpath-cross-version-") as tmp:
        for interpreter,phase in ((old,"old-create"),(new,"new-restore"),(old,"old-restore")):
            subprocess.run([str(Path(interpreter).resolve()),"-B",str(Path(__file__).resolve()),"--stage",tmp,phase],check=True,timeout=90)
    print("CROSS_VERSION_RECOVERY_OK old_to_new=true new_to_old=true revisions=3 synthetic_only=true service_started=false",flush=True)

if __name__=="__main__":
    if os.name!="nt" or os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted":
        raise SystemExit("hosted Windows qualification only")
    if len(sys.argv)==4 and sys.argv[1]=="--stage":stage(*sys.argv[2:])
    elif len(sys.argv)==3:main(*sys.argv[1:])
    else:raise SystemExit("two isolated interpreter paths required")
