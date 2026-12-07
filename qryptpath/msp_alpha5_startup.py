"""Experimental Alpha 5 startup admission for pre-provisioned stores.

No provisioning, service registration, migration, retirement or activation
at startup. Caller must provision dedicated Windows ACLs and independently
retained audit anchors. No plaintext fallback or automatic receipt replay.
"""
from .msp_third_audit_activation import activate_third_generation
from .msp_audit_archive import ordinary,parent_check
from .msp_archive_admission import _no_sidecars
from .msp_save_receipts import ReceiptWorkspace
from .msp_access import AccessRegistry
from .msp_receipt_rpc import ReceiptBroker
from .msp_active_windows_service import ActiveReceiptRuntime

def admit_pilot(workspace,registry,workspace_key,registry_key,legacy,source,successor,
                new_key,entries,archives,catalog_key,stream,*,anchors):
    if type(anchors) is not dict or set(anchors)!={
        'expected_segments','expected_tip','generation_ids','successor_id',
        'expected_legacy_identity','expected_active_identity',
        'expected_successor_identity','expected_successor_sha256'}:
        raise ValueError('explicit startup anchors required')
    keys=[workspace_key,registry_key,new_key,catalog_key]+[k for _,a,b in archives for k in (a,b)]
    if any(type(k) is not bytes or len(k)!=32 for k in keys) or len(set(keys))!=len(keys):
        raise ValueError('independent pilot keys required')
    paths=[ordinary(p) for p in (workspace,registry,legacy,source,successor,*[a[0] for a in archives])]
    if len(set(paths))!=len(paths):raise ValueError('separate pilot stores required')
    for p in paths:parent_check(p)
    # Only these two stores may require native rollback journal recovery
    # after a save. Refuse WAL/SHM and linked or oversized sidecars.
    for p in paths[:2]:_no_sidecars(p,rollback_recovery=True)
    w=ReceiptWorkspace(paths[0],workspace_key)
    r=AccessRegistry(paths[1],registry_key)
    if not w.integrity():raise ValueError('workspace integrity refused')
    with r.connection() as db:
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('registry integrity refused')
    r.users()
    b=ReceiptBroker(w,r)
    try:
        j=activate_third_generation(legacy,source,successor,new_key,entries,archives,
              catalog_key,stream,authorized=True,reopen_only=True,**anchors)
        if j.verify()['unresolved_intents']:
            raise ValueError('offline receipt recovery required before pilot startup')
        return b,j
    except BaseException:
        b.close()
        raise

def pilot_runtime(name,owner,client,*args,**kwargs):
    # No endpoint exists until all encrypted stores and authority have passed.
    from .msp_windows_pipe import Native,sid
    if Native().current_sid()!=sid(owner) or sid(client)==owner:
        raise PermissionError('dedicated service identity required')
    b,j=admit_pilot(*args,**kwargs)
    try:
        return ActiveReceiptRuntime(name,owner,client,b,j,recover=False)
    except BaseException:
        b.close()
        raise
