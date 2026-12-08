"""Empty-state MSP initialization candidate; no service activation.

Caller supplies independently retained keys and a private, exclusive directory
with reviewed Windows ACLs. Keys/passwords are never written by this module.
No synthetic tenants, fixture histories, default credentials, or auto-retry.
First-generation journal only; advanced archive/rotation admission is separate.
"""
import json,os,stat,hashlib
from pathlib import Path
from .core import identifier
from .msp_access import AccessRegistry,password_bytes
from .msp_save_receipts import ReceiptWorkspace
from .msp_receipt_rpc import ReceiptBroker
from .msp_service_audit import AuditJournal
from .msp_audit_archive import ordinary,parent_check

FILES=('workspace.db','registry.db','audit.db')
START='INITIALIZATION-STARTED'
START_CONTENT=b'QryptPath empty-state initialization v1\n'
DONE='INITIALIZATION-COMPLETE.json'
LIMIT=16*1024*1024

def keys_check(keys):
    if len(keys)!=3 or any(type(k) is not bytes or len(k)!=32 for k in keys) or len(set(keys))!=3:
        raise ValueError('three distinct 32-byte keys required')

def private_root(root):
    root=Path(root)
    if not root.is_absolute() or '..' in root.parts:raise ValueError('absolute private directory required')
    s=root.lstat()
    if not stat.S_ISDIR(s.st_mode) or root.is_symlink() or getattr(s,'st_file_attributes',0)&0x400:
        raise ValueError('ordinary private directory required')
    parent_check(root/'probe')
    return root

def exclusive_write(path,data):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_BINARY',0),0o600)
    with os.fdopen(fd,'wb') as f:
        f.write(data);f.flush();os.fsync(f.fileno())

def hash_store(path):
    p=ordinary(path);parent_check(p)
    h=hashlib.sha256();n=0
    with p.open('rb') as f:
        for block in iter(lambda:f.read(1024*1024),b''):
            n+=len(block)
            if n>LIMIT:raise ValueError('initial store capacity exceeded')
            h.update(block)
    return dict(bytes=n,sha256=h.hexdigest())

def inspect_empty(root,keys,admin):
    w=ReceiptWorkspace(root/FILES[0],keys[0])
    r=AccessRegistry(root/FILES[1],keys[1])
    j=AuditJournal(root/FILES[2],keys[2])
    if not w.integrity() or w.clients()!=[]:raise ValueError('empty workspace required')
    with w.connection() as db:
        if db.execute('SELECT count(*) FROM save_receipts_v1').fetchone()!=(0,):
            raise ValueError('empty receipt store required')
    with r.connection() as db:
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
            raise ValueError('registry integrity refused')
    account=r.account(admin)
    if len(r.users())!=1 or account is None or account[:3]!=('admin',None,1):
        raise ValueError('one explicit administrator required')
    b=ReceiptBroker(w,r)
    b.close()
    v=j.verify()
    if not v['valid'] or v['events']!=0 or v['unresolved_intents']!=0:
        raise ValueError('empty audit required')
    return dict(schema='qryptpath-empty-state-initialization-1',audit_generation=1,
        tenants=0,revisions=0,audit_events=0,administrator_count=1,
        stores={n:hash_store(root/n) for n in FILES},service_started=False,
        external_freshness_verified=False,production_authorized=False)

def initialize(root,workspace_key,registry_key,audit_key,admin,password,*,authorized=False):
    if authorized is not True:raise PermissionError('explicit initialization authorization required')
    keys=(workspace_key,registry_key,audit_key);keys_check(keys)
    identifier(admin);password_bytes(password)
    root=private_root(root)
    if any(root.iterdir()):raise FileExistsError('empty private directory required; inspect partial state manually')
    exclusive_write(root/START,START_CONTENT)
    # Never remove partial files or replay initialization on failure.
    w=ReceiptWorkspace.create(root/FILES[0],keys[0])
    w.initialize_receipts(authorized=True)
    AccessRegistry.create(root/FILES[1],keys[1],admin,password,workspace=w)
    AuditJournal.create(root/FILES[2],keys[2])
    report=inspect_empty(root,keys,admin)
    if {p.name for p in root.iterdir()}!={START,*FILES}:
        raise ValueError('unexpected initial directory content')
    raw=(json.dumps(report,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
    exclusive_write(root/DONE,raw)
    return verify_initial(root,*keys,admin)

def verify_initial(root,workspace_key,registry_key,audit_key,admin):
    keys=(workspace_key,registry_key,audit_key);keys_check(keys);identifier(admin)
    root=private_root(root)
    if {p.name for p in root.iterdir()}!={START,DONE,*FILES}:
        raise ValueError('incomplete initial state')
    marker=ordinary(root/START)
    with marker.open('rb') as f:raw=f.read(len(START_CONTENT)+1)
    if raw!=START_CONTENT:raise ValueError('initialization marker refused')
    marker=ordinary(root/DONE)
    with marker.open('rb') as f:raw=f.read(65537)
    if len(raw)>65536:raise ValueError('initialization receipt capacity')
    report=inspect_empty(root,keys,admin)
    expected=(json.dumps(report,sort_keys=True,separators=(',',':'))+'\n').encode('ascii')
    if raw!=expected:raise ValueError('initialization receipt mismatch')
    return report
