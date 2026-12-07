"""Alpha5.19: inventory embedded Python module names without execution.

Read PyInstaller TOCs and base_library.zip metadata only, from the exact
receipt-bound derivative. Classification is a review hint, not provenance
or license clearance. Never extract, import, or execute embedded modules.
"""
import argparse,hashlib,json,re,sys,zipfile
from pathlib import Path,PurePosixPath
from PyInstaller.archive.readers import CArchiveReader
from paired_build import canonical,ROLES
from stage_local_build import ordinary,directory,HEX,sha
from system_runtime_stage import verify

MAX_ENTRIES=20000
MAX_NAME=512
MAX_TOTAL=256*1024*1024
NAME=re.compile(r'[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\Z')

def module_category(name):
    if not NAME.fullmatch(name):return 'unclassified-review-required'
    root=name.split('.')[0]
    if root=='qryptpath':return 'project-name-candidate'
    if root in sys.stdlib_module_names:return 'stdlib-name-candidate'
    if root.startswith(('pyimod','pyiboot','pyi_rth')):return 'pyinstaller-name-candidate'
    return 'third-party-or-unknown-review-required'

def bounded_names(names):
    result=list(names)
    if len(result)>MAX_ENTRIES or len(set(result))!=len(result):
        raise ValueError('archive entry count or duplicate refused')
    for n in result:
        if type(n) is not str or not 1<=len(n)<=MAX_NAME or any(ord(c)<32 for c in n):
            raise ValueError('invalid archive entry name')
    return sorted(result)

def zip_rows(path):
    result=[]
    with zipfile.ZipFile(path) as z:
        entries=z.infolist()
        names=bounded_names([m.filename for m in entries])
        if sum(m.file_size for m in entries)>MAX_TOTAL:raise ValueError('base archive capacity')
        for n in names:
            pos=PurePosixPath(n)
            if pos.is_absolute() or '..' in pos.parts or '\\' in n or ':' in n:
                raise ValueError('unsafe base archive entry')
            m=z.getinfo(n)
            name=n[:-4].replace('/','.') if n.endswith('.pyc') else None
            if name and name.endswith('.__init__'):name=name[:-9]
            result.append(dict(path=n,bytes=m.file_size,module=name,
                category=module_category(name) if name else 'non-module-review-required'))
    return result

def exe_rows(path):
    archive=CArchiveReader(str(path))
    entries=[];modules=[]
    for n in bounded_names(archive.toc.keys()):
        rec=archive.toc[n]
        kind=rec[-1]
        if type(kind) is not str or len(kind)!=1:raise ValueError('unknown archive entry kind')
        entries.append(dict(name=n,typecode=kind))
        if kind=='z':
            pyz=archive.open_embedded_archive(n)
            for mod in bounded_names(pyz.toc.keys()):
                modules.append(dict(archive=n,module=mod,category=module_category(mod)))
            if len(modules)>MAX_ENTRIES:raise ValueError('embedded module capacity')
    if not modules:raise ValueError('embedded Python archive required')
    return entries,modules

def build(original,pair_manifest,pair_digest,receipt,server_digest,derivative,derivation,derivation_digest,out):
    plan=verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,derivation,derivation_digest)
    root=directory(Path(derivative).absolute())
    out=Path(out).absolute()
    if root==out or root in out.parents:raise ValueError('report outside package required')
    roles={}
    for role in ROLES:
        base=root/role;files=plan['retained'][role]
        exe=role+'.exe';zipname='_internal/base_library.zip'
        if exe not in files or zipname not in files:raise ValueError('required archive missing')
        exe_path=ordinary(base/exe);zip_path=ordinary(base/zipname)
        carchive,pyz=exe_rows(exe_path)
        base_rows=zip_rows(zip_path)
        roles[role]=dict(executable_sha256=files[exe]['sha256'],
            base_library_sha256=files[zipname]['sha256'],carchive_entries=carchive,
            pyz_modules=pyz,base_library_entries=base_rows)
    verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,derivation,derivation_digest)
    report=dict(schema='qryptpath-alpha5-embedded-inventory-1',
        original_pair_sha256=pair_digest,derivation_sha256=derivation_digest,
        python_version=sys.version.split()[0],roles=roles,
        module_code_executed=False,license_review_complete=False,redistribution_authorized=False,
        limitations=['TOC names do not establish code origin or exact version.',
            'Embedded module bytes and license obligations require separate review.',
            'No embedded code extraction or execution.'])
    with out.open('xb') as f:f.write(canonical(report))
    print('ALPHA519_EMBEDDED_INVENTORY_OK pyz='+str(sum(len(r['pyz_modules']) for r in roles.values()))+
        ' base='+str(sum(len(r['base_library_entries']) for r in roles.values()))+
        ' sha256='+sha(out)+' redistribution_authorized=false')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('original','pair_manifest','receipt','derivative','derivation','output'):p.add_argument(n,type=Path)
    for n in ('pair','server','derivation'):p.add_argument('--'+n+'-sha256',required=True)
    a=p.parse_args()
    build(a.original,a.pair_manifest,a.pair_sha256,a.receipt,a.server_sha256,a.derivative,a.derivation,a.derivation_sha256,a.output)
