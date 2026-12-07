"""Alpha5.12: compose the verified server with a separately frozen client.

Synthetic evaluation only. No installation, privileges, secret generation,
customer data, or redistribution. Use an exclusive trusted build workspace.
"""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
from local_build import SOURCE_SHA,HEX,ordinary,sha,new_dir,platform_check
from stage_local_build import inventory,verify,directory,LOCK_SHA,strict_object
from ntfs_streams import refuse_named_streams

CLIENT_COMMIT='450055e5adfb555719323d968edd7e868e276418'
ROLES=('QryptPath-MSP-Client','QryptPath-MSP-Server')
COLLECTOR='collectors/msp_windows_certificates_v2.ps1'
MAX_MANIFEST=4*1024*1024

def canonical(data):
    return (json.dumps(data,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode('ascii')

def git(root,*args):
    return subprocess.check_output(['git','-C',str(root),*args],timeout=60)

def client_source(root):
    # Exact tracked source tree, no modified or untracked build inputs.
    root=directory(Path(root).absolute())
    if git(root,'rev-parse','HEAD').decode().strip()!=CLIENT_COMMIT or git(root,'status','--porcelain','--untracked-files=all'):
        raise ValueError('clean pinned client source required')
    if git(root,'ls-files','--',COLLECTOR).decode().strip()!=COLLECTOR:
        raise ValueError('tracked collector required')
    return root

def package_rows(root):
    root=directory(Path(root).absolute())
    if {x.name for x in root.iterdir()}!=set(ROLES):
        raise ValueError('unexpected paired package root')
    refuse_named_streams(root)
    rows={}
    for role in ROLES:
        data=inventory(root/role)
        if role+'.exe' not in data:raise ValueError('missing role executable')
        rows[role]=data
    client=rows[ROLES[0]]
    if any('sqlcipher' in n.casefold() for n in client):
        raise ValueError('SQLCipher filename in client')
    if not any(n.endswith('/'+COLLECTOR) or n==COLLECTOR for n in client):
        raise ValueError('read-only collector missing')
    if not any('sqlcipher' in n.casefold() for n in rows[ROLES[1]]):
        raise ValueError('server SQLCipher files missing')
    return rows

def manifest(root,server_receipt,server_digest):
    data=package_rows(root)
    if data[ROLES[1]]!=verify(Path(root)/ROLES[1],server_receipt,server_digest):
        raise ValueError('server receipt mismatch')
    return dict(schema='qryptpath-alpha5-pair-1',client_commit=CLIENT_COMMIT,
                server_source_sha256=SOURCE_SHA,wheel_lock_sha256=LOCK_SHA,
                server_receipt_sha256=server_digest,packages=data,
                installation_authorized=False,redistribution_authorized=False)

def validate(root,report,digest,server_receipt,server_digest):
    p=ordinary(Path(report).absolute());directory(p.parent);refuse_named_streams(p)
    if not HEX.fullmatch(digest):raise ValueError('independent pair digest required')
    with p.open('rb') as f:raw=f.read(MAX_MANIFEST+1)
    if len(raw)>MAX_MANIFEST or hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError('pair manifest digest mismatch')
    candidate=json.loads(raw,object_pairs_hook=strict_object)
    expected=manifest(root,server_receipt,server_digest)
    # Canonical comparison preserves JSON boolean/integer distinctions.
    if raw!=canonical(expected) or candidate!=expected:
        raise ValueError('pair manifest mismatch')
    return expected

def copy_verified(src,dst,rows):
    dst.mkdir()
    for n,r in sorted(rows.items()):
        old=ordinary(src/n);refuse_named_streams(old)
        target=dst/n;target.parent.mkdir(parents=True,exist_ok=True);directory(target.parent)
        total=0;h=hashlib.sha256()
        with old.open('rb') as reader,target.open('xb') as writer:
            for block in iter(lambda:reader.read(1024*1024),b''):
                total+=len(block)
                if total>r['bytes']:raise ValueError('package changed during copy')
                h.update(block);writer.write(block)
            writer.flush();os.fsync(writer.fileno())
        if total!=r['bytes'] or h.hexdigest()!=r['sha256']:raise ValueError('package changed during copy')
    if inventory(dst)!=rows or inventory(src)!=rows:raise ValueError('copy readback mismatch')

def build(server,server_receipt,server_digest,client_repo,builder,output,launcher):
    platform_check()
    server=directory(Path(server).absolute())
    server_rows=verify(server,server_receipt,server_digest)
    source=client_source(client_repo)
    python=ordinary(Path(builder).absolute())
    # Caller must use the exact previously wheel-locked build interpreter.
    launcher=ordinary(Path(launcher).absolute())
    out=Path(output).absolute()
    if any(out==p or p in out.parents for p in (server,source)):
        raise ValueError('separate output required')
    out=new_dir(out)
    work=out/'work';work.mkdir()
    dist=out/'pair';dist.mkdir()
    subprocess.run([str(python),'-I','-m','PyInstaller','--noconfirm','--clean',
        '--onedir','--console','--noupx','--name',ROLES[0],'--paths',str(source),
        '--exclude-module','sqlcipher3','--add-data',str(source/COLLECTOR)+':collectors',
        '--distpath',str(dist),'--workpath',str(work/'build'),'--specpath',str(work),
        str(launcher)],cwd=source,check=True,timeout=600)
    if git(source,'status','--porcelain','--untracked-files=all'):
        raise ValueError('client source changed during build')
    client=dist/ROLES[0]
    with (client/'LICENSE').open('xb') as f:f.write((source/'LICENSE').read_bytes())
    copy_verified(server,dist/ROLES[1],server_rows)
    plan=manifest(dist,server_receipt,server_digest)
    report=out/'pair-manifest.json'
    with report.open('xb') as f:f.write(canonical(plan))
    digest=sha(report)
    validate(dist,report,digest,server_receipt,server_digest)
    # --help exits before opening a connection or constructing the desktop.
    subprocess.run([str(client/(ROLES[0]+'.exe')),'--help'],cwd=client,check=True,timeout=30)
    validate(dist,report,digest,server_receipt,server_digest)
    print('ALPHA512_PAIR_BUILD_OK client_files='+str(len(plan['packages'][ROLES[0]]))+
          ' server_files='+str(len(server_rows))+' manifest_sha256='+digest+
          ' installed=false redistributed=false',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='action',required=True)
    b=sub.add_parser('build')
    for k in ('server','server_receipt','client_repo','builder','output','launcher'):
        b.add_argument(k,type=Path)
    b.add_argument('--server-sha256',required=True)
    v=sub.add_parser('verify')
    for k in ('pair','manifest','server_receipt'):v.add_argument(k,type=Path)
    v.add_argument('--pair-sha256',required=True);v.add_argument('--server-sha256',required=True)
    a=p.parse_args()
    if a.action=='build':
        build(a.server,a.server_receipt,a.server_sha256,a.client_repo,a.builder,a.output,a.launcher)
    else:
        validate(a.pair,a.manifest,a.pair_sha256,a.server_receipt,a.server_sha256)
        print('ALPHA512_PAIR_VERIFIED installation_authorized=false')
if __name__=='__main__':main()
