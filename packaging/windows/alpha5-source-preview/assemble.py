"""Assemble and verify a deterministic source-only Alpha5.3 preview.

Git objects are read, never checked out or executed. No network, native build,
installation, binary redistribution, or secret files. Run from a trusted clone
containing the exact pinned commits.
"""
import argparse,hashlib,json,re,subprocess,zipfile
from pathlib import Path,PurePosixPath

BASE='ceb4df085d28572859039fb3003364a175bd8a97'
LAB='99c674a4cfd40ed18911e1d990443cf050685c41'
DOC='44ed17c8d20a03c9f950f0fc74e1494a7aa4074d'
DOC_PATH='packaging/windows/alpha5-source-preview/README.md'
OVERLAY=tuple('qryptpath/'+n+'.py' for n in (
    'msp_save_receipts','msp_service_audit','msp_receipt_rpc','msp_windows_service',
    'msp_active_windows_service','msp_audit_archive','msp_archive_chain',
    'msp_archive_admission','msp_audit_successor','msp_audit_retirement',
    'msp_audit_activation','msp_audit_digest','msp_active_audit_archive',
    'msp_mixed_archive_catalog','msp_mixed_audit_successor','msp_active_audit_retirement',
    'msp_cold_audit_retirement','msp_third_audit_activation','msp_alpha5_startup',
    'msp_alpha5_lab_profile'))
TOOLS=tuple('packaging/windows/'+n for n in (
    'msp_alpha5_lab_launcher.py','v8_install_journal.py','v8_journal_guard.py',
    'v8_dpapi_key.py','v8_registration_recovery.py','v8_alpha5_registration.py',
    'v8_alpha5_registration_bridge.ps1'))
TESTS=tuple('tests/'+n for n in ('windows_alpha5_install_lab.ps1',
    'windows_alpha5_service_client_lab.py','windows_alpha5_profile_lab.py'))
BASE_EXTRA=('LICENSE','requirements-sqlcipher-lts-win-cp314-x64.txt',
    'packaging/windows/QryptPath-LabService.psm1','examples/synthetic.json',
    'tests/windows_pipe_cross_sid.py')
BUILD_REQ=b'pyinstaller==6.22.3\npyinstaller-hooks-contrib==2026.10\naltgraph==0.17.5\npackaging==26.4\npefile==2024.8.26\npywin32-ctypes==0.2.3\nsetuptools==84.2.1\n'
NAME='QryptPath-Alpha5.3-source-preview.zip'
MAX_FILE=4*1024*1024
MAX_TOTAL=64*1024*1024
HEX=re.compile(r'[0-9a-f]{64}\Z')

def sha(data):return hashlib.sha256(data).hexdigest()
def canonical(data):return (json.dumps(data,sort_keys=True,indent=2,ensure_ascii=True)+'\n').encode('ascii')
def git(root,*args):
    return subprocess.check_output(['git','-C',str(root),*args],timeout=60)
def path_ok(name):
    return (type(name) is str and len(name)<=240 and name.isascii()
            and all(re.fullmatch(r'[A-Za-z0-9_.-]+',p) and p not in ('.','..') for p in name.split('/')))
def tree(root,commit):
    if git(root,'rev-parse',commit+'^{commit}').decode().strip()!=commit:
        raise ValueError('commit mismatch')
    result={}
    for row in git(root,'ls-tree','-r','-z',commit).split(b'\0'):
        if not row:continue
        head,path=row.split(b'\t',1)
        mode,kind,oid=head.decode().split()
        result[path.decode('utf-8')]=(mode,kind,oid)
    return result
def read_blob(root,listing,path):
    mode,kind,oid=listing[path]
    if mode not in ('100644','100755') or kind!='blob' or not path_ok(path):
        raise ValueError('ordinary source blob required')
    size=int(git(root,'cat-file','-s',oid))
    if size>MAX_FILE:raise ValueError('source capacity exceeded')
    data=git(root,'cat-file','blob',oid)
    if len(data)!=size or b'\0' in data:raise ValueError('source text refused')
    data.decode('utf-8')
    return data

def build(root,out):
    root=Path(root);out=Path(out)
    if out.exists() or out.is_symlink():raise ValueError('new archive required')
    base,lab,doc=(tree(root,c) for c in (BASE,LAB,DOC))
    selected={p:(BASE,base,p) for p in base if p.startswith('qryptpath/') and p.endswith('.py')}
    selected.update({p:(BASE,base,p) for p in BASE_EXTRA})
    selected.update({p:(LAB,lab,p) for p in (*OVERLAY,*TOOLS,*TESTS)})
    selected['README.md']=(DOC,doc,DOC_PATH)
    files={p:read_blob(root,listing,source) for p,(_,listing,source) in selected.items()}
    files['requirements-alpha5-build.txt']=BUILD_REQ
    manifest=dict(schema=1,kind='source-only',base=BASE,overlay=LAB,documentation=DOC,
        files={p:dict(sha256=sha(data),bytes=len(data),
            source_commit=selected[p][0] if p in selected else None)
            for p,data in sorted(files.items())})
    files['MANIFEST.json']=canonical(manifest)
    if sum(map(len,files.values()))>MAX_TOTAL:raise ValueError('archive capacity exceeded')
    with zipfile.ZipFile(out,'x',compression=zipfile.ZIP_STORED) as z:
        for p,data in sorted(files.items()):
            info=zipfile.ZipInfo(p,(2026,12,7,0,0,0));info.create_system=3
            info.external_attr=0o100644<<16
            z.writestr(info,data)
    return verify(out,sha(out.read_bytes()))

def verify(path,expected):
    if not HEX.fullmatch(expected):raise ValueError('independent ZIP digest required')
    p=Path(path)
    if p.stat().st_size>MAX_TOTAL+2*1024*1024 or sha(p.read_bytes())!=expected:
        raise ValueError('archive digest mismatch')
    with zipfile.ZipFile(p) as z:
        infos=z.infolist();names=[i.filename for i in infos]
        if len(names)>4096 or len(set(n.lower() for n in names))!=len(names):
            raise ValueError('duplicate or excessive entries')
        if any(not path_ok(i.filename) or i.is_dir() or i.file_size>MAX_FILE or
               i.compress_type!=zipfile.ZIP_STORED or (i.external_attr>>16)!=0o100644 for i in infos):
            raise ValueError('archive entry refused')
        if sum(i.file_size for i in infos)>MAX_TOTAL:raise ValueError('archive capacity exceeded')
        m=json.loads(z.read('MANIFEST.json'))
        if (m.get('schema'),m.get('kind'),m.get('base'),m.get('overlay'),m.get('documentation'))!=(1,'source-only',BASE,LAB,DOC):
            raise ValueError('manifest context refused')
        if set(names)!=set(m['files'])|{'MANIFEST.json'}:raise ValueError('manifest inventory mismatch')
        for name,record in m['files'].items():
            if not name.endswith(('.py','.ps1','.psm1','.md','.txt','.json')) and name!='LICENSE':
                raise ValueError('non-source entry refused')
            data=z.read(name)
            if b'\0' in data or len(data)!=record['bytes'] or sha(data)!=record['sha256']:
                raise ValueError('source hash mismatch')
            data.decode('utf-8')
    return dict(files=len(names)-1,bytes=p.stat().st_size,sha256=expected,kind='source-only')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    b=sub.add_parser('build');b.add_argument('--repo',type=Path,required=True);b.add_argument('--output',type=Path,required=True)
    v=sub.add_parser('verify');v.add_argument('archive',type=Path);v.add_argument('--sha256',required=True)
    a=p.parse_args()
    result=build(a.repo,a.output) if a.command=='build' else verify(a.archive,a.sha256)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
