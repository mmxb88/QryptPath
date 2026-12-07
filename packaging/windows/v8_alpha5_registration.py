"""Alpha5 synthetic registration transaction and forward-only removal.

Requires a staged, independently trusted frozen package, pre-provisioned
encrypted stores, dedicated accounts, rights and ACLs. Never starts a service,
deletes package files, changes rights or removes private data. Hosted lab only.
"""
import argparse,hashlib,hmac,os,re,sys
from pathlib import Path
import v8_journal_guard as guard
from v8_registration_recovery import Adapter as NativeAdapter
from v8_dpapi_key import unseal,MAX_BLOB,PREFIX

KEYS=('workspace','registry','audit','archive','catalog','next','active-archive','third')
DBS=('workspace','registry','audit','archive','successor','active-archive','third')

def digest(path,limit=256*1024*1024):
    fd=guard.opened(path,os.O_RDONLY)
    with os.fdopen(fd,'rb') as f:
        h=hashlib.sha256();total=0
        for chunk in iter(lambda:f.read(1024*1024),b''):
            total+=len(chunk)
            if total>limit:raise ValueError('file size refused')
            h.update(chunk)
        return h.hexdigest()

def package_digest(root):
    folder=root/'server'
    guard.check(folder.lstat(),directory=True)
    files={}
    for p in folder.rglob('*'):
        info=p.lstat()
        if p.is_dir():guard.check(info,directory=True);continue
        guard.check(info)
        files[p.relative_to(folder).as_posix()]=digest(p)
        if len(files)>4096:raise ValueError('package capacity refused')
    if 'QryptPath-MSP-Server.exe' not in files:raise ValueError('server absent')
    return hashlib.sha256(guard.journal.canonical(files)).hexdigest()

class Adapter(NativeAdapter):
    def __init__(self,root,name,pipe,owner,client,crash):
        self.root=root;self.args=[str(root),name,pipe,owner,client];self.crash=crash
        self.bridge=Path(__file__).with_name('v8_alpha5_registration_bridge.ps1')
        self.identity=hashlib.sha256(guard.journal.canonical(
            ['alpha5-registration-v1',*self.args,package_digest(root)])).hexdigest()

    def private_digest(self):
        p=self.root/'private'
        guard.check(p.lstat(),directory=True)
        guard.check((self.root/'anchors').lstat(),directory=True)
        names=('SYNTHETIC-ONLY','ALPHA5-LAB',*(n+'.key' for n in KEYS),*(n+'.db' for n in DBS))
        actual={x.name for x in p.iterdir()}
        if actual-set(names)-{'result.json'} or set(names)-actual:
            raise ValueError('private layout or outstanding sidecar refused')
        files={n:digest(p/n) for n in actual}
        files['anchors/rotation.json']=digest(self.root/'anchors'/'rotation.json')
        return hashlib.sha256(guard.journal.canonical(files)).hexdigest()

def uninstall(control,adapter):
    # Authenticate the committed installation record, using exactly its
    # original DPAPI context. Application writes since install are allowed.
    root=control/'journal-commit'
    guard.check(root.lstat(),directory=True)
    bound=hashlib.sha256(guard.journal.canonical(
        [str(root),adapter.identity,['register'],'dpapi-user-v1'])).hexdigest()
    guard.check((root/'intent.json').lstat())
    fd=guard.opened(root/'journal.key',os.O_RDONLY)
    with os.fdopen(fd,'rb') as f:key=unseal(f.read(MAX_BLOB+len(PREFIX)+1),bytes.fromhex(bound))
    install=guard.journal.Journal(root/'intent.json',key,bound,('register',))
    if install.read()['status']!='committed':raise ValueError('committed ownership required')
    identity=hashlib.sha256(guard.journal.canonical(['alpha5-remove-v1',bound])).hexdigest()
    removal=guard.journal.Journal(root/'removal.json',hmac.digest(key,b'alpha5 removal v1','sha256'),identity,('register',))
    baseline=adapter.private_digest()
    if os.path.lexists(removal.path):
        guard.check(removal.path.lstat());record=removal.read()
        if record['baseline']!=baseline or record['status'] not in ('pending','committed') or record['attempted']!=1:
            raise ValueError('removal context changed')
    else:
        if adapter.state('register')!='owned':raise ValueError('stopped owned service required')
        record=dict(schema=1,identity=identity,baseline=baseline,attempted=1,status='pending')
        removal.write(record)
    state=adapter.state('register')
    if record['status']=='committed':
        if state!='absent':raise ValueError('unexpected service after removal')
        return 'removed'
    if adapter.crash=='before':os._exit(71)
    if state=='owned':adapter.undo('register')
    elif state!='absent':raise ValueError('foreign or running service refused')
    if adapter.state('register')!='absent' or adapter.private_digest()!=baseline:
        raise ValueError('removal verification refused')
    removal.write(dict(record,status='committed'))
    return 'removed'

def main():
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=('install','recover','remove'))
    p.add_argument('root',type=Path);p.add_argument('slot',choices=('before','after','undo','commit'))
    for name in ('name','pipe','owner','client'):p.add_argument(name)
    p.add_argument('crash',choices=('none','before','after','undo'))
    a=p.parse_args()
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise ValueError('hosted Windows only')
    if not re.fullmatch(r'[A-Z]:\\qp[0-9a-f]{10}',str(a.root)):raise ValueError('isolated root required')
    guard.check(a.root.lstat(),directory=True)
    control=a.root/'install-control'
    with guard.exclusive(control):
        adapter=Adapter(a.root,a.name,a.pipe,a.owner,a.client,a.crash)
        if a.action=='remove':
            if a.slot!='commit' or a.crash=='after':raise ValueError('removal scope refused')
            result=uninstall(control,adapter)
        else:
            result=guard.session(control/('journal-'+a.slot),adapter.identity,adapter,
                       a.action,authorized=True,steps=('register',),key_format='dpapi-user-v1')
    print('RECOVERY='+result,flush=True)
    return 0 if result in ('committed','committed-no-rollback','rolled-back','removed') else 2
if __name__=='__main__':sys.exit(main())
