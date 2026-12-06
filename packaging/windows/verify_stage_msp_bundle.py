"""Verify and stage an authenticated QryptPath laboratory bundle.

Standard library only. Never executes the package, provisions credentials,
changes ACLs, installs services or replaces files. Trusted private staging
parent required; this is not an adversarial-filesystem sandbox.
"""
import argparse,hashlib,io,json,os,re,stat,sys,zipfile
from pathlib import Path

MAX_ARCHIVE=128*1024*1024
MAX_TOTAL=384*1024*1024
MAX_FILES=10000
ROLES=('client','server','admin')
TOP={'MANIFEST.json','MSP-LAB-DEPLOYMENT.md','QryptPath-LabService.psm1'}
SETUP={'QryptPath-LabSetup.psm1','QryptPath-LabSetupGUI.psm1','QryptPath-LabServiceGUI.psm1'}
SAFE=re.compile(r'[A-Za-z0-9_.+ -]+\Z')
RESERVED={'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}

def unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('duplicate JSON key')
        result[k]=v
    return result

def digest(data):return hashlib.sha256(data).hexdigest()

def safe_name(name):
    parts=name.split('/')
    if len(name)>240 or any(not SAFE.fullmatch(p) or p in ('.','..') or p.endswith((' ','.')) or p.split('.')[0].upper() in RESERVED for p in parts):
        raise ValueError('unsafe path')
    if name in TOP or name in SETUP:return
    if len(parts)<2 or parts[0] not in ROLES:raise ValueError('unexpected package path')
    role=parts[0];exe='QryptPath-MSP-'+role.title()+'.exe'
    if parts[1] in ('LICENSE',exe):
        if len(parts)!=2:raise ValueError('invalid leaf')
    elif parts[1] not in ('runtime-notices','_internal') or len(parts)<3:raise ValueError('unexpected payload')
    if any(p.lower().endswith(('.key','.db','.dpapi','.pem','.pfx','.p12')) or p.lower() in ('bootstrap.json','analyst.json','synthetic-only') for p in parts):raise ValueError('private material refused')

def verified_bundle(path,expected_sha):
    if type(expected_sha) is not str or not re.fullmatch('[0-9a-f]{64}',expected_sha):raise ValueError('trusted expected SHA-256 required')
    with Path(path).open('rb') as f:raw=f.read(MAX_ARCHIVE+1)
    if not 1<=len(raw)<=MAX_ARCHIVE or digest(raw)!=expected_sha:raise ValueError('archive identity mismatch')
    files={};folded=set();total=0
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries=z.infolist()
        if not 1<=len(entries)<=MAX_FILES:raise ValueError('member count')
        for i in entries:
            name=i.filename;safe_name(name)
            mode=(i.external_attr>>16)&0xffff
            if i.is_dir() or stat.S_IFMT(mode) not in (0,stat.S_IFREG) or i.flag_bits&1:raise ValueError('invalid member type')
            if name.casefold() in folded:raise ValueError('duplicate member')
            folded.add(name.casefold());total+=i.file_size
            if total>MAX_TOTAL or i.file_size>MAX_ARCHIVE:raise ValueError('payload size')
            files[name]=z.read(i)
            if len(files[name])!=i.file_size:raise ValueError('size mismatch')
    for name in folded:
        parts=name.split('/')
        if any('/'.join(parts[:i]) in folded for i in range(1,len(parts))):raise ValueError('file/directory conflict')
    if not TOP<=files.keys() or len(files['MANIFEST.json'])>4*1024*1024:raise ValueError('manifest missing or oversized')
    m=json.loads(files['MANIFEST.json'].decode('utf-8'),object_pairs_hook=unique)
    if type(m) is not dict or m.get('schema') not in (2,3) or m.get('synthetic_only') is not True or m.get('signed') is not False:raise ValueError('unsupported laboratory manifest')
    provenance={'client_server','admin'}
    if m['schema']==3:
        provenance.add('deployment')
        if not SETUP<=files.keys():raise ValueError('missing deployment modules')
    elif SETUP.intersection(files):raise ValueError('unexpected deployment modules')
    for key,expected,pattern in (('sources',provenance,'[0-9a-f]{40}'),('qualification_runs',provenance,'[0-9]+'),('artifacts',set(ROLES),'[0-9a-f]{64}')):
        obj=m[key]
        if type(obj) is not dict or set(obj)!=expected or any(type(x) is not str or not re.fullmatch(pattern,x) for x in obj.values()):raise ValueError('invalid provenance')
    rows=m['files'];seen=set()
    if type(rows) is not list or len(rows)!=len(files)-1:raise ValueError('manifest count')
    for r in rows:
        if type(r) is not dict or set(r)!= {'path','size','sha256'}:raise ValueError('invalid manifest row')
        p=r['path']
        if type(p) is not str or p=='MANIFEST.json' or p in seen or p not in files:raise ValueError('manifest member mismatch')
        if type(r['size']) is not int or r['size']!=len(files[p]) or r['sha256']!=digest(files[p]):raise ValueError('payload integrity mismatch')
        seen.add(p)
    if seen!=files.keys()-{'MANIFEST.json'}:raise ValueError('manifest coverage')
    for role in ROLES:
        if role+'/QryptPath-MSP-'+role.title()+'.exe' not in files or role+'/LICENSE' not in files or not any(n.startswith(role+'/_internal/') for n in files) or not any(n.startswith(role+'/runtime-notices/') for n in files):raise ValueError('incomplete component')
    return files,m

def stage(files,destination,*,confirmed=False):
    if confirmed is not True:raise ValueError('explicit private staging confirmation required')
    p=Path(destination)
    if not p.is_absolute() or '..' in p.parts:raise ValueError('absolute new destination required')
    for parent in p.parents:
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or getattr(s,'st_file_attributes',0)&0x400:raise ValueError('unsafe staging parent')
    p.mkdir(mode=0o700) # exclusive, no replace or automatic cleanup
    for name,data in sorted(files.items()):
        target=p.joinpath(*name.split('/'));target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with target.open('xb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        if digest(target.read_bytes())!=digest(data):raise ValueError('staged payload mismatch')
    return len(files)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive',required=True);p.add_argument('--sha256',required=True)
    p.add_argument('--destination');p.add_argument('--confirm-private-synthetic',action='store_true')
    a=p.parse_args(argv)
    try:
        files,m=verified_bundle(a.archive,a.sha256)
        if a.destination:stage(files,a.destination,confirmed=a.confirm_private_synthetic)
    except Exception:
        print('QRYPTPATH_BUNDLE_REFUSED: inspect isolated partial output if present',file=sys.stderr)
        return 2
    print('QRYPTPATH_BUNDLE_VERIFIED',len(files),'staged='+str(bool(a.destination)).lower(),'signed=false')
    return 0
if __name__=='__main__':raise SystemExit(main())
