"""Extended frozen local suite audit, using isolated synthetic inputs only."""
import json
import secrets
import tempfile
from pathlib import Path
from .msp_first_run import provision, RECOVERY_KEY_NAME
from .msp_local_receipt_client import LocalClient, Refused
from .msp_active_portfolio_recovery import backup_active,restore_active,verify_receipted_state
from .msp_initial_key_custody import load
from .msp_report_manifest import create_bundle,verify_bundle
from .msp_local_runtime_diagnostic import require

def refused(action,expected):
    try:action()
    except expected:return
    raise ValueError('expected refusal not observed')

def run():
    flags=dict(offline=True,synthetic=True,private_acl_confirmed=True)
    with tempfile.TemporaryDirectory(prefix='qryptpath-a10-audit-') as tmp:
        root=Path(tmp).absolute()
        state,vault,recovery,keydir,newvault=(root/n for n in ('state','vault','recovery','key','restored-vault'))
        for p in (state,vault,recovery,keydir,newvault):p.mkdir()
        owner_password=secrets.token_urlsafe(32)
        analyst_password=secrets.token_urlsafe(32)
        require(provision(state,vault,recovery,keydir,'owner',owner_password,
                          confirmed=True,synthetic=True,private_acl_confirmed=True)['complete'] is True)
        paths={}
        for tenant in ('alpha','beta'):
            p=root/(tenant+'.json')
            p.write_text(json.dumps(dict(tenant=tenant,assets=[dict(id='ca',role='signature',
                algorithm='RSA',duration_months=8,confidentiality_months=None,criticality=5,
                depends_on=[],evidence='synthetic-ca')])),encoding='utf-8')
            paths[tenant]=p
        c=LocalClient(state,vault,**flags)
        try:
            require(c.login('owner',owner_password)==[])
            for tenant in paths:
                require(c.commit_import(c.prepare_tenant(tenant,paths[tenant],[60,180]))==1)
            c.add_user('analyst',analyst_password,'analyst','alpha')
            c.logout()
            require(c.login('analyst',analyst_password)==['alpha'])
            refused(lambda:c.call('read',token=c.token,tenant='beta',revision=1),Refused)
            refused(lambda:c.call('list_users',token=c.token),Refused)
            p=c.prepare_import('alpha',paths['alpha'],[60,180])
            require(c.commit_import(p)==2)
            refused(lambda:c.commit_import(p),Refused)
            report=c.read('alpha')
            require(report['analysis']['tenant']=='alpha' and report['inventory_size']==1)
            dst=root/'report.html'
            require(c.export('alpha',dst,'fr')==2)
            before=dst.read_bytes()
            refused(lambda:c.export('alpha',dst,'fr'),FileExistsError)
            require(dst.read_bytes()==before)
            raw=paths['alpha'].read_bytes()
            report_key=secrets.token_bytes(32)
            data,manifest=create_bundle(raw,'json','alpha',2,[60,180],'html','fr',report_key)
            verified=verify_bundle(data,manifest,raw,'json','alpha',2,[60,180],'html','fr',report_key)
            require(verified['authenticated'] is True and verified['migration_authorized'] is False)
            refused(lambda:verify_bundle(data+b'!',manifest,raw,'json','alpha',2,[60,180],'html','fr',report_key),PermissionError)
            c.logout()
            require(set(c.login('owner',owner_password))=={'alpha','beta'})
            c.revoke_user('analyst')
            c.logout()
            refused(lambda:c.login('analyst',analyst_password),Refused)
        finally:c.close()
        key=(keydir/RECOVERY_KEY_NAME).read_bytes()
        proof=backup_active(state,vault,recovery,root/'backup',key,offline=True)
        require(proof['receipt_count']==3)
        restored=restore_active(root/'backup',recovery,root/'restored',newvault,key,offline=True)
        require(restored['receipt_count']==3 and restored['audit_head']==proof['audit_head'])
        c=LocalClient(root/'restored',newvault,**flags)
        try:
            refused(lambda:c.login('analyst',analyst_password),Refused)
            require(set(c.login('owner',owner_password))=={'alpha','beta'})
            require(c.tenants=={'alpha':2,'beta':1})
            require(c.commit_import(c.prepare_import('alpha',paths['alpha'],[60,180]))==3)
            c.logout()
        finally:c.close()
        require(verify_receipted_state(root/'restored',load(newvault))['receipt_count']==4)
    require(not root.exists())
    return dict(schema='qryptpath-a10-extended-diagnostic-1',complete=True,
                tenants=2,restored_receipts=4,cross_tenant_denied=True,
                nonadmin_directory_denied=True,stale_preview_denied=True,
                report_no_overwrite=True,report_authenticated=True,tampered_report_denied=True,
                revoked_account_denied=True,temporary_directory_removed=True,
                synthetic_only=True,service_started=False,production_authorized=False)
