"""Alpha5.14: exact native byte matches and wheel notice inventory.

Read-only review evidence, not license clearance, source provenance proof,
or a claim that a filename determines a loaded DLL. No installation.
"""
import argparse,hashlib,json,sys,zipfile
from pathlib import Path
from local_build import PINS,wheel_lock,ordinary,sha
from paired_build import validate,canonical,ROLES
from stage_local_build import LOCK_SHA,MAX_FILE,MAX_TOTAL,MAX_FILES,HEX
from ntfs_streams import refuse_named_streams
from native_distribution_inventory import inspect_pe,PE_SUFFIX

MAX_WHEEL_ENTRIES=20000
MAX_NOTICE=2*1024*1024
MAX_NATIVE_INPUT=2*1024*1024*1024

def digest_stream(reader,limit):
    h=hashlib.sha256();n=0
    for chunk in iter(lambda:reader.read(1024*1024),b''):
        n+=len(chunk)
        if n>limit:raise ValueError('review byte capacity exceeded')
        h.update(chunk)
    return h.hexdigest(),n

def notice_path(name):
    parts=name.lower().split('/')
    last=parts[-1]
    return (any(p.endswith('.dist-info') for p in parts) and
            ('licenses' in parts or last.startswith(('license','copying','notice','copyright'))))

def wheel_candidates(folder):
    root,_=wheel_lock(folder,LOCK_SHA)
    lock=json.loads((root/'wheel-lock.json').read_bytes())
    native={};notices={};total=0
    for name in sorted(PINS):
        rec=lock['wheels'][name]
        path=ordinary(root/rec['filename']);refuse_named_streams(path)
        found=[]
        with zipfile.ZipFile(path) as z:
            entries=z.infolist()
            if len(entries)>MAX_WHEEL_ENTRIES or len({x.filename for x in entries})!=len(entries):
                raise ValueError('wheel entry capacity or duplicate')
            for m in entries:
                if m.is_dir():continue
                is_native=Path(m.filename).suffix.lower() in PE_SUFFIX
                is_notice=notice_path(m.filename)
                if not (is_native or is_notice):continue
                limit=MAX_FILE if is_native else MAX_NOTICE
                if m.file_size>limit:raise ValueError('wheel review entry too large')
                with z.open(m) as f:h,n=digest_stream(f,limit)
                if n!=m.file_size:raise ValueError('wheel entry length mismatch')
                total+=n
                if total>MAX_NATIVE_INPUT:raise ValueError('wheel review capacity exceeded')
                row=dict(distribution=name,version=rec['version'],wheel_sha256=rec['sha256'],
                         member=m.filename,bytes=n,sha256=h)
                if is_native:native.setdefault(h,[]).append(row)
                if is_notice:found.append(row)
        notices[name]=found
        if sha(path)!=rec['sha256']:raise ValueError('wheel changed during review')
    return native,notices

def runtime_candidates(root):
    # Hash only the native files in the trusted CPython root and explicit
    # standard runtime directories. Not the full machine or system DLL store.
    root=Path(root).absolute()
    result={};excluded=[];count=0;total=0
    for folder in (root,root/'DLLs'):
        if not folder.is_dir():continue
        if folder.is_symlink() or getattr(folder.lstat(),'st_file_attributes',0)&0x400:
            raise ValueError('linked runtime candidate directory refused')
        for p in sorted(folder.iterdir()):
            if p.suffix.lower() not in PE_SUFFIX:continue
            count+=1
            if count>MAX_FILES:raise ValueError('runtime review capacity exceeded')
            try:
                ordinary(p);refuse_named_streams(p)
            except (ValueError,OSError):
                excluded.append(dict(path=p.relative_to(root).as_posix(),reason='reference-file-not-admitted'))
                continue
            n=p.stat().st_size
            if n>MAX_FILE:raise ValueError('runtime file capacity exceeded')
            total+=n
            if total>MAX_NATIVE_INPUT or count>MAX_FILES:raise ValueError('runtime review capacity exceeded')
            with p.open('rb') as f:h,seen=digest_stream(f,n)
            if seen!=n:raise ValueError('runtime file changed')
            result.setdefault(h,[]).append(dict(path=p.relative_to(root).as_posix(),bytes=n,sha256=h))
    return result,excluded

def classify(rec,wheels,runtime):
    w=wheels.get(rec['sha256'],[]);p=runtime.get(rec['sha256'],[])
    return dict(wheel_byte_matches=w,python_runtime_byte_matches=p,
        origin_status='exact-byte-match-candidate' if w or p else 'unmapped-review-required')

def review(pair,manifest,pair_digest,receipt,server_digest,wheelhouse,python_root):
    plan=validate(pair,manifest,pair_digest,receipt,server_digest)
    wheel_native,notices=wheel_candidates(wheelhouse)
    runtime,excluded=runtime_candidates(python_root)
    rows=[]
    for role in ROLES:
        for name,rec in sorted(plan['packages'][role].items()):
            if Path(name).suffix.lower() not in PE_SUFFIX:continue
            pe=inspect_pe(Path(pair).absolute()/role/name,rec)
            rows.append(dict(role=role,path=name,**rec,**pe,**classify(rec,wheel_native,runtime)))
    if not rows:raise ValueError('native review required')
    validate(pair,manifest,pair_digest,receipt,server_digest)
    return dict(schema='qryptpath-alpha5-native-origin-review-1',pair_manifest_sha256=pair_digest,
                wheel_lock_sha256=LOCK_SHA,native=rows,wheel_notice_inventory=notices,runtime_reference_exclusions=excluded,
                unmatched_native=sum(r['origin_status']=='unmapped-review-required' for r in rows),
                native_count=len(rows),license_review_complete=False,
                independent_provenance_verified=False,redistribution_authorized=False,
                limitations=['Exact byte matches are candidate origin evidence only.',
                    'Generated executables and transformed native files may be unmatched.',
                    'Embedded Python modules, transitive runtime components and Microsoft terms require separate review.',
                    'Notice presence does not establish sufficiency or legal clearance.'])

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for k in ('pair','manifest','receipt','wheelhouse','python_root','output'):p.add_argument(k,type=Path)
    p.add_argument('--pair-sha256',required=True);p.add_argument('--server-sha256',required=True)
    a=p.parse_args()
    if not HEX.fullmatch(a.pair_sha256) or not HEX.fullmatch(a.server_sha256):raise ValueError('digest refused')
    out=a.output.absolute();root=a.pair.absolute()
    if out==root or root in out.parents:raise ValueError('report outside pair required')
    result=review(root,a.manifest,a.pair_sha256,a.receipt,a.server_sha256,a.wheelhouse,a.python_root)
    with out.open('xb') as f:f.write(canonical(result))
    print('ALPHA514_NATIVE_REVIEW_OK native='+str(result['native_count'])+
          ' unmapped='+str(result['unmatched_native'])+' notice_wheels='+str(len(result['wheel_notice_inventory']))+' runtime_reference_exclusions='+str(len(result['runtime_reference_exclusions']))+
          ' sha256='+sha(out)+' redistribution_authorized=false',flush=True)
if __name__=='__main__':main()
