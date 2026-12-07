"""Alpha5.18: prepare an auditable notice dossier for a system-runtime pair.

No binaries copied, no legal approval, no assertion of exact upstream versions.
The supplied review must refer to the SAME original build as the derivative.
"""
import argparse,hashlib,json
from pathlib import Path
from paired_build import canonical,ROLES
from stage_local_build import ordinary,directory,HEX,new_dir
from ntfs_streams import refuse_named_streams
from system_runtime_stage import verify
from system_runtime_pair import copy_one

MAX_REPORT=16*1024*1024
NOTICE_ROOT='packaging/windows/notices-lts'
# Existing repository texts are review candidates, not verified license grants.
CANDIDATES=('CPython-3.14.10-LICENSE.txt','LibTomMath-LICENSE.txt',
    'OpenSSL-3.5.10-LICENSE.txt','OpenSSL-3.5.9-LICENSE.txt',
    'PyInstaller-6.22.3-COPYING.txt','PyInstaller-hooks-contrib-2026.10-LICENSE.txt',
    'SQLCipher-4.21.0-LICENSE.txt','SQLite-3.50.4-LICENSE.md',
    'Tcl-9.0.4-license.terms','Tk-9.0.4-license.terms','bzip2-1.0.8-LICENSE.txt',
    'libffi-3.4.4-LICENSE.txt','mpdecimal-4.0.0-COPYRIGHT.txt',
    'rotki-pysqlcipher3-LICENSE.txt','xz-5.2.5-COPYING.txt',
    'zlib-ng-2.2.4-LICENSE.md','zstd-1.5.7-LICENSE.txt')
NATIVE={'.dll','.exe','.pyd'}

def load_review(path,digest):
    p=ordinary(Path(path).absolute());directory(p.parent);refuse_named_streams(p)
    if not HEX.fullmatch(digest):raise ValueError('independent native review digest required')
    with p.open('rb') as f:raw=f.read(MAX_REPORT+1)
    if len(raw)>MAX_REPORT or hashlib.sha256(raw).hexdigest()!=digest:
        raise ValueError('native review digest mismatch')
    from stage_local_build import strict_object
    d=json.loads(raw,object_pairs_hook=strict_object)
    if d.get('schema')!='qryptpath-alpha5-native-origin-review-1' or d.get('redistribution_authorized') is not False or d.get('license_review_complete') is not False:
        raise ValueError('unexpected review scope')
    return d

def reconcile(plan,review):
    if review['pair_manifest_sha256']!=plan['original_pair_sha256']:
        raise ValueError('review and derivative originate from different builds')
    original={}
    for role in ROLES:
        for group in ('retained','omitted'):
            for name,rec in plan[group][role].items():
                if Path(name).suffix.lower() in NATIVE:
                    original[(role,name)]=rec
    seen={}
    for row in review['native']:
        key=(row['role'],row['path'])
        if key in seen or key not in original or any(row[k]!=original[key][k] for k in ('bytes','sha256')):
            raise ValueError('native origin row mismatch')
        seen[key]=row
    if set(seen)!=set(original):raise ValueError('native origin coverage incomplete')
    kept=[]
    for (role,name),row in sorted(seen.items()):
        if name not in plan['retained'][role]:continue
        kept.append(dict(role=role,path=name,sha256=row['sha256'],bytes=row['bytes'],
            origin_status=row['origin_status'],wheel_byte_matches=row['wheel_byte_matches'],
            python_runtime_byte_matches=row['python_runtime_byte_matches'],
            license_status='review-required'))
    return kept

def notice_inventory(repo):
    root=directory(Path(repo).absolute())
    source={'LICENSE':root/'LICENSE'}
    source.update({n:root/NOTICE_ROOT/n for n in CANDIDATES})
    rows={}
    for name,path in sorted(source.items()):
        ordinary(path);directory(path.parent);refuse_named_streams(path)
        with path.open('rb') as f:raw=f.read(2*1024*1024+1)
        if not raw or len(raw)>2*1024*1024:raise ValueError('notice capacity')
        rows[name]=dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
    return source,rows

def build(original,pair_manifest,pair_digest,receipt,server_digest,derivative,derivation,derivation_digest,native_review,review_digest,repo,out):
    plan=verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,derivation,derivation_digest)
    review=load_review(native_review,review_digest)
    kept=reconcile(plan,review)
    source,notices=notice_inventory(repo)
    out=Path(out).absolute()
    for protected in (original,derivative,repo):
        protected=Path(protected).absolute()
        if out==protected or protected in out.parents or out in protected.parents:
            raise ValueError('independent dossier directory required')
    out=new_dir(out);folder=out/'notice-candidates';folder.mkdir()
    for name,path in source.items():copy_one(path,folder/name,notices[name])
    proof=dict(schema='qryptpath-alpha5-notice-dossier-1',original_pair_sha256=pair_digest,
        derivation_sha256=derivation_digest,native_review_sha256=review_digest,
        retained_native=kept,notice_candidates=notices,
        wheel_notice_inventory=review['wheel_notice_inventory'],
        unresolved=['exact upstream versions and transitive native notices',
            'embedded Python modules and PyInstaller bootloader/runtime hook obligations',
            'SQLCipher wheel and bundled cryptographic components',
            'Microsoft system prerequisite compatibility and applicable terms',
            'corresponding source or other obligations where applicable',
            'independent review and final release approval'],
        license_review_complete=False,redistribution_authorized=False)
    with (out/'review-dossier.json').open('xb') as f:f.write(canonical(proof))
    verify(original,pair_manifest,pair_digest,receipt,server_digest,derivative,derivation,derivation_digest)
    print('ALPHA518_NOTICE_DOSSIER_READY native='+str(len(kept))+' notice_candidates='+str(len(notices))+' redistribution_authorized=false')

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('original','pair_manifest','receipt','derivative','derivation','native_review','repo','output'):p.add_argument(n,type=Path)
    for n in ('pair','server','derivation','review'):p.add_argument('--'+n+'-sha256',required=True)
    a=p.parse_args()
    build(a.original,a.pair_manifest,a.pair_sha256,a.receipt,a.server_sha256,a.derivative,a.derivation,a.derivation_sha256,a.native_review,a.review_sha256,a.repo,a.output)
