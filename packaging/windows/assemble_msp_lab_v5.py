"""Assemble three previously qualified artifact ZIPs without rebuilding.

Caller must authenticate each artifact against the recorded GitHub SHA-256.
No extraction into the filesystem, no secret files, no publication.
"""
import argparse,hashlib,json,re,stat,zipfile
from pathlib import Path,PurePosixPath

MAX_BYTES=128*1024*1024
SAFE=re.compile(r'[A-Za-z0-9_.+ -]+\Z')
RESERVED={'CON','PRN','AUX','NUL',*(f'COM{i}' for i in range(1,10)),*(f'LPT{i}' for i in range(1,10))}

def read_artifact(path,role,digest):
    if not re.fullmatch(r'[0-9a-f]{64}',digest):raise ValueError('expected SHA-256')
    p=Path(path)
    if not 0<p.stat().st_size<=MAX_BYTES or hashlib.sha256(p.read_bytes()).hexdigest()!=digest:raise ValueError('artifact identity mismatch')
    files={};seen=set();total=0
    exe='QryptPath-MSP-'+role.title()+'.exe'
    with zipfile.ZipFile(p) as z:
        entries=z.infolist()
        if not 1<=len(entries)<=10000:raise ValueError('archive member count')
        for i in entries:
            raw=i.filename.rstrip('/')
            parts=raw.split('/')
            if any(not SAFE.fullmatch(x) or x in ('.','..') or x.endswith((' ','.')) or x.split('.')[0].upper() in RESERVED for x in parts):
                raise ValueError('unsafe member')
            mode=(i.external_attr>>16)&0xffff
            if stat.S_IFMT(mode) not in (0,stat.S_IFREG,stat.S_IFDIR) or i.flag_bits&1:raise ValueError('unsafe member type')
            key=raw.casefold()
            if key in seen:raise ValueError('duplicate member')
            seen.add(key)
            if i.is_dir():continue
            if parts[0] not in (exe,'LICENSE','runtime-notices','_internal'):raise ValueError('unexpected package root')
            if parts[0] in (exe,'LICENSE') and len(parts)!=1:raise ValueError('invalid package root')
            if any(x.lower().endswith(('.key','.db','.dpapi','.pem','.pfx','.p12')) or x.lower() in ('bootstrap.json','analyst.json','synthetic-only') for x in parts):raise ValueError('private material refused')
            if role=='client' and parts[0]!='runtime-notices' and any('sqlcipher' in x.lower() for x in parts):raise ValueError('SQLCipher in client')
            total+=i.file_size
            if total>MAX_BYTES:raise ValueError('uncompressed size limit')
            files[role+'/'+raw]=z.read(i)
    if role+'/'+exe not in files or role+'/LICENSE' not in files or not any(x.startswith(role+'/_internal/') for x in files) or not any(x.startswith(role+'/runtime-notices/') for x in files):raise ValueError('incomplete package')
    return files

def assemble(args):
    files=read_artifact(args.client,'client',args.client_sha)
    files.update(read_artifact(args.server,'server',args.server_sha))
    files.update(read_artifact(args.admin,'admin',args.admin_sha))
    for name in ('QryptPath-LabService.psm1','MSP-LAB-DEPLOYMENT.md','QryptPath-LabSetup.psm1','QryptPath-LabSetupGUI.psm1','QryptPath-LabServiceGUI.psm1'):
        data=(Path(args.docs)/name).read_bytes()
        if not 1<=len(data)<=1024*1024:raise ValueError('documentation size')
        files[name]=data
    if not all(re.fullmatch(r'[0-9a-f]{40}',x) for x in (args.source,args.admin_source,args.deployment_source)):raise ValueError('source identity required')
    if not all(re.fullmatch(r'[0-9]+',x) for x in (args.run,args.admin_run,args.deployment_run)):raise ValueError('qualification run required')
    manifest=dict(schema=3,sources={'client_server':args.source,'admin':args.admin_source,'deployment':args.deployment_source},
                  qualification_runs={'client_server':args.run,'admin':args.admin_run,'deployment':args.deployment_run},
                  artifacts={'client':args.client_sha,'server':args.server_sha,'admin':args.admin_sha},
                  synthetic_only=True,signed=False,
                  files=[dict(path=k,size=len(v),sha256=hashlib.sha256(v).hexdigest()) for k,v in sorted(files.items())])
    files['MANIFEST.json']=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode()
    output=Path(args.output)
    with zipfile.ZipFile(output,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for k,v in sorted(files.items()):
            info=zipfile.ZipInfo(k,(2026,12,6,0,0,0));info.compress_type=zipfile.ZIP_DEFLATED
            info.external_attr=0o100644<<16
            z.writestr(info,v)
    with zipfile.ZipFile(output) as z:
        if z.testzip() is not None or set(z.namelist())!=set(files):raise ValueError('archive verification failed')
        for k,v in files.items():
            if z.read(k)!=v:raise ValueError('archive payload mismatch')
    print('MSP_BUNDLE_OK',hashlib.sha256(output.read_bytes()).hexdigest(),output.stat().st_size,len(files))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('client','client-sha','server','server-sha','admin','admin-sha','source','run','admin-source','admin-run','deployment-source','deployment-run','docs','output'):p.add_argument('--'+arg,required=True)
    assemble(p.parse_args())
if __name__=='__main__':main()
