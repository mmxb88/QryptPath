"""Alpha5.16 system-runtime candidate; preserve the original verified pair.

Exact observed path policy, not a license conclusion. No installation,
download, deletion, or change to the OS. Trusted exclusive workspace only.
"""
import argparse,hashlib,os,subprocess
from pathlib import Path
from paired_build import validate,canonical,ROLES
from stage_local_build import inventory,ordinary,directory,sha,new_dir,HEX
from ntfs_streams import refuse_named_streams

COMMON=frozenset(["_internal/VCRUNTIME140.dll","_internal/api-ms-win-core-console-l1-1-0.dll","_internal/api-ms-win-core-datetime-l1-1-0.dll","_internal/api-ms-win-core-debug-l1-1-0.dll","_internal/api-ms-win-core-errorhandling-l1-1-0.dll","_internal/api-ms-win-core-fibers-l1-1-0.dll","_internal/api-ms-win-core-fibers-l1-1-1.dll","_internal/api-ms-win-core-file-l1-1-0.dll","_internal/api-ms-win-core-file-l1-2-0.dll","_internal/api-ms-win-core-file-l2-1-0.dll","_internal/api-ms-win-core-handle-l1-1-0.dll","_internal/api-ms-win-core-heap-l1-1-0.dll","_internal/api-ms-win-core-interlocked-l1-1-0.dll","_internal/api-ms-win-core-kernel32-legacy-l1-1-1.dll","_internal/api-ms-win-core-libraryloader-l1-1-0.dll","_internal/api-ms-win-core-localization-l1-2-0.dll","_internal/api-ms-win-core-memory-l1-1-0.dll","_internal/api-ms-win-core-namedpipe-l1-1-0.dll","_internal/api-ms-win-core-processenvironment-l1-1-0.dll","_internal/api-ms-win-core-processthreads-l1-1-0.dll","_internal/api-ms-win-core-processthreads-l1-1-1.dll","_internal/api-ms-win-core-profile-l1-1-0.dll","_internal/api-ms-win-core-rtlsupport-l1-1-0.dll","_internal/api-ms-win-core-string-l1-1-0.dll","_internal/api-ms-win-core-synch-l1-1-0.dll","_internal/api-ms-win-core-synch-l1-2-0.dll","_internal/api-ms-win-core-sysinfo-l1-1-0.dll","_internal/api-ms-win-core-sysinfo-l1-2-0.dll","_internal/api-ms-win-core-timezone-l1-1-0.dll","_internal/api-ms-win-core-util-l1-1-0.dll","_internal/api-ms-win-crt-conio-l1-1-0.dll","_internal/api-ms-win-crt-convert-l1-1-0.dll","_internal/api-ms-win-crt-environment-l1-1-0.dll","_internal/api-ms-win-crt-filesystem-l1-1-0.dll","_internal/api-ms-win-crt-heap-l1-1-0.dll","_internal/api-ms-win-crt-locale-l1-1-0.dll","_internal/api-ms-win-crt-math-l1-1-0.dll","_internal/api-ms-win-crt-process-l1-1-0.dll","_internal/api-ms-win-crt-runtime-l1-1-0.dll","_internal/api-ms-win-crt-stdio-l1-1-0.dll","_internal/api-ms-win-crt-string-l1-1-0.dll","_internal/api-ms-win-crt-time-l1-1-0.dll","_internal/api-ms-win-crt-utility-l1-1-0.dll","_internal/ucrtbase.dll"])
CLIENT_ONLY='_internal/api-ms-win-crt-private-l1-1-0.dll'

def select(plan):
    retained={};omitted={}
    for role in ROLES:
        files=plan['packages'][role]
        allowed=COMMON|({CLIENT_ONLY} if role==ROLES[0] else set())
        observed={n for n in files if Path(n).name.lower().startswith(('api-ms-win-','vcruntime','ucrtbase'))}
        if observed!=allowed:
            raise ValueError('runtime layout differs from reviewed exact paths')
        retained[role]={n:rec for n,rec in files.items() if n not in allowed}
        omitted[role]={n:rec for n,rec in files.items() if n in allowed}
        if role+'.exe' not in retained[role]:raise ValueError('role executable missing')
    return retained,omitted

def verify_derivative(root,retained):
    root=directory(Path(root).absolute());refuse_named_streams(root)
    if {p.name for p in root.iterdir()}!=set(ROLES):
        raise ValueError('derivative root mismatch')
    for role in ROLES:
        if inventory(root/role)!=retained[role]:raise ValueError('derivative file mismatch')

def copy_one(src,dst,rec):
    ordinary(src);refuse_named_streams(src)
    dst.parent.mkdir(parents=True,exist_ok=True);directory(dst.parent)
    h=hashlib.sha256();n=0
    with src.open('rb') as a,dst.open('xb') as b:
        for chunk in iter(lambda:a.read(1024*1024),b''):
            n+=len(chunk)
            if n>rec['bytes']:raise ValueError('source changed')
            h.update(chunk);b.write(chunk)
        b.flush();os.fsync(b.fileno())
    if n!=rec['bytes'] or h.hexdigest()!=rec['sha256']:raise ValueError('source changed')

def derive(pair,manifest,pair_digest,receipt,server_digest,out):
    plan=validate(pair,manifest,pair_digest,receipt,server_digest)
    retained,omitted=select(plan)
    src=Path(pair).absolute();out=Path(out).absolute()
    if '..' in out.parts or out==src or src in out.parents:raise ValueError('separate destination required')
    out=new_dir(out);root=out/'pair';root.mkdir()
    for role in ROLES:
        (root/role).mkdir()
        for name,rec in sorted(retained[role].items()):
            copy_one(src/role/name,root/role/name,rec)
    verify_derivative(root,retained)
    validate(src,manifest,pair_digest,receipt,server_digest)
    proof=dict(schema='qryptpath-alpha5-system-runtime-pair-1',original_pair_sha256=pair_digest,
        original_server_receipt_sha256=server_digest,retained=retained,omitted=omitted,
        requires_system_vc_x64=True,installation_authorized=False,redistribution_authorized=False)
    report=out/'derivation.json'
    with report.open('xb') as f:f.write(canonical(proof))
    return root,proof,report

def restricted_environment(source):
    # Windows treats environment variable names case-insensitively.
    # A plain dict copy does not; canonicalize without accepting ambiguous values.
    env={}
    for key,value in source.items():
        upper=key.upper()
        if upper in env and env[upper]!=value:
            raise ValueError('ambiguous environment variable')
        env[upper]=value
    windows=env.get('SYSTEMROOT')
    if not windows:raise ValueError('Windows system root unavailable')
    root=Path(windows)
    if not root.is_absolute() or not (root/'System32').is_dir():
        raise ValueError('Windows system root refused')
    env['PATH']=str(root/'System32')+';'+str(root)
    for key in list(env):
        if key.startswith(('PYTHON','_PYI')):env.pop(key)
    return env

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('pair','manifest','receipt','output'):p.add_argument(k,type=Path)
    p.add_argument('--pair-sha256',required=True);p.add_argument('--server-sha256',required=True)
    p.add_argument('--hosted-smoke',action='store_true')
    a=p.parse_args()
    if a.hosted_smoke and (os.name!='nt' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted'):
        raise ValueError('hosted smoke only')
    root,proof,report=derive(a.pair,a.manifest,a.pair_sha256,a.receipt,a.server_sha256,a.output)
    if a.hosted_smoke:
        for role in ROLES:
            print('ALPHA516_SMOKE_START role='+role,flush=True)
            # Exclude the build environment and source tree from PATH.
            env=restricted_environment(os.environ)
            subprocess.run([str(root/role/(role+'.exe')),'--help'],cwd=root/role,env=env,check=True,timeout=30)
            print('ALPHA516_SMOKE_OK role='+role,flush=True)
        verify_derivative(root,proof['retained'])
        validate(a.pair,a.manifest,a.pair_sha256,a.receipt,a.server_sha256)
    print('ALPHA516_SYSTEM_RUNTIME_OK retained='+str(sum(map(len,proof['retained'].values())))+
        ' omitted='+str(sum(map(len,proof['omitted'].values())))+' sha256='+sha(report)+
        ' hosted_help_smoke='+str(a.hosted_smoke).lower()+' redistributed=false',flush=True)
if __name__=='__main__':main()
