"""Experimental coordinated offline backup of encrypted service stores.

Trusted operator must stop the service and exclude all other writers.
External recovery keys are required; key files are never copied.
Manifest HMAC authenticates the exact set under a separate recovery key,
not its freshness. No live backup or in-place restore.
"""
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
from pathlib import Path
from .msp_access import AccessBroker,AccessRegistry
from .msp_encrypted_workspace import EncryptedWorkspace
from .msp_service_audit import AuditJournal,MAX_EVENTS
from .msp_workspace_backup import check_integrity,inventory_digest,MAX_ROWS

NAMES=('workspace.db','registry.db','audit.db')
MAX_FILE=512*1024*1024
MAX_MANIFEST=8192

def regular(path,limit):
    s=path.lstat()
    if not stat.S_ISREG(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400 or s.st_nlink!=1 or not 1<=s.st_size<=limit:
        raise ValueError('invalid offline file')
    return s

def directory(path):
    p=Path(path).absolute()
    for q in (p,*p.parents):
        s=q.lstat()
        if not stat.S_ISDIR(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400:
            raise ValueError('nonregular directory')
    if os.name=='posix' and p.stat().st_mode&0o077:raise ValueError('private directory required')
    return p

def absent_sidecars(p):
    for n in NAMES:
        for suffix in ('-journal','-wal','-shm'):
            q=p/(n+suffix)
            if q.exists() or q.is_symlink():raise ValueError('active or interrupted database refused')

def keys_valid(keys,recovery):
    if type(keys) is not dict or set(keys)!=set(NAMES) or any(type(k) is not bytes or len(k)!=32 for k in (*keys.values(),recovery)):
        raise ValueError('four distinct 32-byte keys required')
    if len(set((*keys.values(),recovery)))!=4:raise ValueError('distinct keys required')

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()

def fingerprint(path):
    initial=regular(path,MAX_FILE)
    h=hashlib.sha256();size=0
    with path.open('rb') as f:
        while True:
            b=f.read(1024*1024)
            if not b:break
            size+=len(b)
            if size>MAX_FILE:raise ValueError('file size')
            h.update(b)
    final=regular(path,MAX_FILE)
    if size!=initial.st_size or (initial.st_ino,initial.st_size,initial.st_mtime_ns)!=(final.st_ino,final.st_size,final.st_mtime_ns):
        raise ValueError('offline source changed')
    return {'size':size,'sha256':h.hexdigest()}

def validate(p,keys):
    absent_sidecars(p)
    for n in NAMES:regular(p/n,MAX_FILE)
    w=EncryptedWorkspace(p/NAMES[0],keys[NAMES[0]])
    r=AccessRegistry(p/NAMES[1],keys[NAMES[1]])
    j=AuditJournal(p/NAMES[2],keys[NAMES[2]])
    b=AccessBroker(w,r)
    try:
        for obj in (w,r,j):
            with obj.connection() as db:
                check_integrity(db)
                if obj is w:count,digest=inventory_digest(db)
        audit=j.verify()
        if audit['valid'] is not True or audit['unresolved_intents']!=0:raise ValueError('audit admission refused')
    finally:b.close()
    absent_sidecars(p)
    return dict(snapshots=count,inventory_sha256=digest,audit_events=audit['events'],workspace_id=r.workspace_id().hex())

def copy_exact(src,dst,expected):
    regular(src,MAX_FILE)
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as out,src.open('rb') as f:
        total=0
        while True:
            block=f.read(1024*1024)
            if not block:break
            total+=len(block)
            if total>expected['size']:raise ValueError('source size changed')
            out.write(block)
        out.flush();os.fsync(out.fileno())
    if fingerprint(dst)!=expected or fingerprint(src)!=expected:raise ValueError('copy mismatch')

def new_directory(path):
    p=Path(path).absolute()
    directory(p.parent)
    p.mkdir(mode=0o700,exist_ok=False)
    return directory(p)

def separate_destination(src,destination):
    p=Path(destination).absolute()
    if '..' in p.parts or p==src or src in p.parents or p in src.parents:
        raise ValueError('separate non-nested destination required')
    directory(p.parent)
    return p

def valid_hex(value,length):
    return type(value) is str and re.fullmatch('[0-9a-f]{'+str(length)+'}',value) is not None

def manifest_schema(m):
    if (type(m) is not dict or set(m)!={'schema','backup_id','files','proof','external_freshness_verified'}
            or type(m['schema']) is not int or m['schema']!=1
            or m['external_freshness_verified'] is not False or not valid_hex(m['backup_id'],32)
            or type(m['files']) is not dict or set(m['files'])!=set(NAMES)):
        raise ValueError('manifest schema refused')
    for entry in m['files'].values():
        if (type(entry) is not dict or set(entry)!={'size','sha256'}
                or type(entry['size']) is not int or not 1<=entry['size']<=MAX_FILE
                or not valid_hex(entry['sha256'],64)):
            raise ValueError('manifest file metadata refused')
    proof=m['proof']
    if (type(proof) is not dict or set(proof)!={'snapshots','inventory_sha256','audit_events','workspace_id'}
            or type(proof['snapshots']) is not int or not 0<=proof['snapshots']<=MAX_ROWS
            or type(proof['audit_events']) is not int or not 0<=proof['audit_events']<=MAX_EVENTS
            or not valid_hex(proof['inventory_sha256'],64) or not valid_hex(proof['workspace_id'],64)):
        raise ValueError('manifest proof refused')

def sign(manifest,key):
    return hmac.digest(key,b'QryptPath coordinated offline backup v1\0'+canonical(manifest),'sha256').hex()

def backup(source,destination,keys,recovery_key,*,offline=False):
    if offline is not True:raise ValueError('explicit stopped-service confirmation required')
    keys_valid(keys,recovery_key)
    src=directory(source)
    destination=separate_destination(src,destination)
    before={n:fingerprint(src/n) for n in NAMES}
    proof=validate(src,keys)
    if {n:fingerprint(src/n) for n in NAMES}!=before:raise ValueError('source changed during validation')
    dst=new_directory(destination)
    for n in NAMES:copy_exact(src/n,dst/n,before[n])
    if validate(dst,keys)!=proof or {n:fingerprint(dst/n) for n in NAMES}!=before or {n:fingerprint(src/n) for n in NAMES}!=before:
        raise ValueError('coordinated copy mismatch')
    absent_sidecars(src)
    manifest=dict(schema=1,backup_id=secrets.token_hex(16),files=before,proof=proof,external_freshness_verified=False)
    envelope=dict(manifest=manifest,mac=sign(manifest,recovery_key))
    fd=os.open(dst/'MANIFEST.json',os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'wb') as f:f.write(canonical(envelope));f.flush();os.fsync(f.fileno())
    return manifest

def verified_manifest(src,recovery_key):
    p=src/'MANIFEST.json';regular(p,MAX_MANIFEST)
    with p.open('rb') as f:raw=f.read(MAX_MANIFEST+1)
    if len(raw)>MAX_MANIFEST:raise ValueError('manifest size refused')
    try:
        envelope=json.loads(raw.decode('utf-8'))
        if type(envelope) is not dict or set(envelope)!={'manifest','mac'} or canonical(envelope)!=raw:
            raise ValueError('invalid manifest')
    except (UnicodeError,RecursionError,TypeError) as exc:
        raise ValueError('invalid manifest') from exc
    m=envelope['manifest']
    manifest_schema(m)
    if not valid_hex(envelope['mac'],64) or not hmac.compare_digest(sign(m,recovery_key),envelope['mac']):
        raise ValueError('manifest authentication refused')
    if set(x.name for x in src.iterdir())!=set(NAMES)|{'MANIFEST.json'}:raise ValueError('unexpected backup members')
    if {n:fingerprint(src/n) for n in NAMES}!=m['files']:raise ValueError('backup payload mismatch')
    return m

def restore(source,destination,keys,recovery_key,*,offline=False):
    if offline is not True:raise ValueError('explicit offline confirmation required')
    keys_valid(keys,recovery_key)
    src=directory(source);destination=separate_destination(src,destination)
    m=verified_manifest(src,recovery_key)
    if validate(src,keys)!=m['proof']:raise ValueError('backup proof mismatch')
    dst=new_directory(destination)
    for n in NAMES:copy_exact(src/n,dst/n,m['files'][n])
    if validate(dst,keys)!=m['proof'] or {n:fingerprint(dst/n) for n in NAMES}!=m['files']:raise ValueError('restore proof mismatch')
    if verified_manifest(src,recovery_key)!=m:raise ValueError('backup changed')
    return dict(restored=True,backup_id=m['backup_id'],snapshots=m['proof']['snapshots'],audit_events=m['proof']['audit_events'],external_freshness_verified=False,keys_copied=False)
