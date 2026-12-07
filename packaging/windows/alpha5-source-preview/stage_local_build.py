"""Alpha5.5: verify and stage an independently anchored local frozen build.

No service registration, elevation, account provisioning, key access or data
deletion. Use an administrator-controlled staging parent on Windows. A
failed partial staging directory is retained for explicit inspection.
"""
import argparse,hashlib,json,os,re,stat,sys
from pathlib import Path
from local_build import SOURCE_SHA,HEX,ordinary,sha,new_dir

LOCK_SHA='ca946bdcae05bca0b3fbc6959a93f0f86c63e9b2421819a50885e1c7353b7a6f'
MAX_FILE=128*1024*1024
MAX_TOTAL=512*1024*1024
MAX_FILES=4096
RESERVED={'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}

def directory(p):
    for q in (p,*p.parents):
        s=q.lstat()
        if not stat.S_ISDIR(s.st_mode) or q.is_symlink() or getattr(s,'st_file_attributes',0)&0x400:
            raise ValueError('ordinary directory chain required')
    return p

def safe_name(name):
    return (type(name) is str and 0<len(name)<=240 and
            all(re.fullmatch(r'[A-Za-z0-9_.+-]+',c) and c not in ('.','..')
                and not c.endswith('.') and c.split('.')[0].upper() not in RESERVED
                for c in name.split('/')))

def strict_object(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise ValueError('duplicate receipt member')
        d[k]=v
    return d

def receipt(path,expected):
    p=ordinary(Path(path).absolute());directory(p.parent)
    if type(expected) is not str or not HEX.fullmatch(expected) or p.stat().st_size>2*1024*1024:
        raise ValueError('independent receipt digest required')
    raw=p.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=expected:raise ValueError('receipt digest mismatch')
    d=json.loads(raw,object_pairs_hook=strict_object)
    if set(d)!= {'schema','kind','source_sha256','wheel_lock_sha256','files'} or (
        d['schema'],d['kind'],d['source_sha256'],d['wheel_lock_sha256'])!=(
        1,'unsigned-local-synthetic-build',SOURCE_SHA,LOCK_SHA):
        raise ValueError('qualified build context required')
    rows=d['files']
    if type(rows) is not dict or not 1<=len(rows)<=MAX_FILES or 'QryptPath-MSP-Server.exe' not in rows:
        raise ValueError('receipt inventory refused')
    names=set();total=0
    for n,r in rows.items():
        if not safe_name(n) or n.casefold() in names:raise ValueError('unsafe or duplicate package path')
        names.add(n.casefold())
        if type(r) is not dict or set(r)!= {'bytes','sha256'} or type(r['bytes']) is not int or not 0<r['bytes']<=MAX_FILE or type(r['sha256']) is not str or not HEX.fullmatch(r['sha256']):
            raise ValueError('file record refused')
        total+=r['bytes']
    if total>MAX_TOTAL:raise ValueError('package capacity refused')
    return rows

def inventory(root):
    root=directory(Path(root).absolute())
    files={};dirs=set();total=0
    pending=[root]
    while pending:
        here=pending.pop()
        for p in here.iterdir():
            n=p.relative_to(root).as_posix()
            if not safe_name(n):raise ValueError('unsafe package path')
            s=p.lstat()
            if stat.S_ISDIR(s.st_mode):
                directory(p);dirs.add(n);pending.append(p)
                if len(dirs)>MAX_FILES:raise ValueError('directory capacity refused')
            else:
                ordinary(p)
                if not 0<s.st_size<=MAX_FILE:raise ValueError('file capacity refused')
                total+=s.st_size
                files[n]=dict(bytes=s.st_size,sha256=sha(p))
                if len(files)>MAX_FILES or total>MAX_TOTAL:raise ValueError('package capacity refused')
    expected_dirs={str(Path(n).parent.as_posix()) for n in files}
    # Every actual directory must be a prefix of at least one receipt file.
    if any(not any(n.startswith(d+'/') for n in files) for d in dirs):
        raise ValueError('unexpected empty directory')
    if len({n.casefold() for n in (*files,*dirs)})!=len(files)+len(dirs):
        raise ValueError('case collision refused')
    return files

def verify(root,report,expected):
    rows=receipt(report,expected)
    if inventory(root)!=rows:raise ValueError('package inventory mismatch')
    return rows

def stage(root,report,expected,destination,*,authorized=False):
    if authorized is not True:raise PermissionError('explicit synthetic staging required')
    src=directory(Path(root).absolute())
    rows=verify(src,report,expected)
    dst=Path(destination).absolute()
    if dst==src or src in dst.parents:raise ValueError('separate destination required')
    dst=new_dir(dst)
    for n,r in sorted(rows.items()):
        old=ordinary(src/n)
        new=dst/n
        new.parent.mkdir(parents=True,exist_ok=True)
        directory(new.parent)
        h=hashlib.sha256();total=0
        with old.open('rb') as source,new.open('xb') as target:
            for chunk in iter(lambda:source.read(1024*1024),b''):
                total+=len(chunk)
                if total>r['bytes']:raise ValueError('source changed during staging')
                h.update(chunk);target.write(chunk)
            target.flush();os.fsync(target.fileno())
        if total!=r['bytes'] or h.hexdigest()!=r['sha256']:raise ValueError('source changed during staging')
    if verify(dst,report,expected)!=rows or verify(src,report,expected)!=rows:
        raise ValueError('staging readback refused')
    return dict(staged=True,files=len(rows),receipt_sha256=expected,
                service_installed=False,data_modified=False)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    for action in ('verify','stage'):
        a=sub.add_parser(action);a.add_argument('package',type=Path)
        a.add_argument('receipt',type=Path);a.add_argument('--receipt-sha256',required=True)
        if action=='stage':
            a.add_argument('--destination',type=Path,required=True)
            a.add_argument('--synthetic-only',action='store_true',required=True)
    a=p.parse_args()
    if a.action=='verify':
        result=dict(verified=True,files=len(verify(a.package,a.receipt,a.receipt_sha256)))
    else:
        result=stage(a.package,a.receipt,a.receipt_sha256,a.destination,authorized=a.synthetic_only)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
