"""Experimental frozen administration executable. Synthetic data only."""
import hashlib,json,os,secrets,sys,tempfile,time
from pathlib import Path
import tkinter as tk
from qryptpath.msp_recovery_desktop import RecoveryDesktop,main
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_coordinated_backup import NAMES
from qryptpath.msp_recovery_admin import KEY_NAMES

def self_test():
    if not getattr(sys,'frozen',False):raise ValueError('frozen executable required')
    with tempfile.TemporaryDirectory(prefix='qryptpath-recovery-lab-') as tmp:
        p=Path(tmp);src=p/'source';keys=p/'keys';rec=p/'recovery'
        for folder in (src,keys,rec):folder.mkdir(mode=0o700)
        backup=p/'backup';restored=p/'restored'
        k={n:secrets.token_bytes(32) for n in NAMES}
        for n,key in k.items():
            with (keys/KEY_NAMES[n]).open('xb') as f:f.write(key)
        recovery=rec/'manifest.key'
        with recovery.open('xb') as f:f.write(secrets.token_bytes(32))
        w=EncryptedWorkspace.create(src/NAMES[0],k[NAMES[0]])
        fixture=json.loads((Path(sys._MEIPASS)/'synthetic.json').read_bytes())
        for t in ('alpha','beta'):
            fixture['tenant']=t
            w.save(t,json.dumps(fixture).encode(),'json',[60,180],0)
        pw=secrets.token_hex(32)
        r=AccessRegistry.create(src/NAMES[1],k[NAMES[1]],'admin',secrets.token_hex(32),workspace=w)
        r.add('analyst',pw,'analyst','alpha')
        r.add('revoked',pw,'viewer','beta');r.revoke('revoked')
        j=AuditJournal.create(src/NAMES[2],k[NAMES[2]])
        correlation=secrets.token_hex(16)
        j.append(correlation,'read','intent');j.append(correlation,'read','success')
        def hashes(folder):
            return {n:hashlib.sha256((folder/n).read_bytes()).hexdigest() for n in NAMES}
        initial=hashes(src)
        root=tk.Tk();root.withdraw()
        d=RecoveryDesktop(root)
        def fill(op,s,dst):
            d.operation.set(op)
            for name,value in dict(source=s,destination=dst,key_directory=keys,recovery_key=recovery).items():
                d.fields[name].set(str(value))
        def invoke():
            d.offline.set(True);d.synthetic.set(True)
            d.run_button.invoke()
            deadline=time.monotonic()+40
            while d.pending and time.monotonic()<deadline:
                root.update();time.sleep(.01)
            if d.pending:raise TimeoutError('recovery worker did not finish')
            if not d.status.cget('text').startswith('Opération terminée'):raise ValueError('GUI recovery refused')
            assert not d.offline.get() and not d.synthetic.get()
        try:
            fill('backup',src,backup)
            d.run_button.invoke()
            assert not d.pending and not backup.exists()
            invoke()
            fill('restore',backup,restored);invoke()
            assert hashes(src)==hashes(restored)==initial
            assert set(x.name for x in backup.iterdir())==set(NAMES)|{'MANIFEST.json'}
            assert set(x.name for x in restored.iterdir())==set(NAMES)
            rw=EncryptedWorkspace(restored/NAMES[0],k[NAMES[0]])
            rr=AccessRegistry(restored/NAMES[1],k[NAMES[1]])
            rj=AuditJournal(restored/NAMES[2],k[NAMES[2]])
            b=AccessBroker(rw,rr)
            try:
                token=b.login('analyst',pw)
                assert b.clients(token)==[{'tenant':'alpha','revision':1}]
                try:b.login('revoked',pw)
                except PermissionError:pass
                else:raise AssertionError('revoked account admitted')
                assert rj.events()==j.events()
            finally:b.close()
            d.offline.set(True);d.synthetic.set(True);d.run_button.invoke()
            deadline=time.monotonic()+40
            while d.pending and time.monotonic()<deadline:root.update();time.sleep(.01)
            assert not d.pending and d.status.cget('text').startswith('Opération refusée')
            assert hashes(restored)==initial
            d.close();assert d.closed
        finally:
            if not d.closed and not d.pending:root.destroy()
        print('MSP_ADMIN_FROZEN_OK native_tk=true backup=true restore=true databases=3 audit_events=2 revoked_refused=true overwrite_refused=true keys_copied=false',flush=True)

if __name__=='__main__':
    if sys.argv[1:]==['--synthetic-self-test']:self_test()
    else:main()
