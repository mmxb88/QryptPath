"""Derive a Windows 10+ portable profile from the exact retained pilot archive."""
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path,PurePosixPath

ARTIFACT_SHA='08c83c49ca102c3f374526e2ab1c8be534b25d6105376cf2761e41a50ba2e16e'
PAYLOAD_SHA='7612a80e6296d11365537b518c0a61424f6dcbd44309b44fa1c5695a184d0b99'
ROOT='QryptPath/'
SYSTEM_DLL=re.compile(r'_internal/(?:api-ms-win-(?:core|crt)-[a-z0-9-]+\.dll|ucrtbase\.dll|vcruntime140\.dll)',re.I)

def sha(data):return hashlib.sha256(data).hexdigest()

def derive(artifact,destination,notice,readme,receipt):
    raw=Path(artifact).read_bytes()
    if sha(raw)!=ARTIFACT_SHA:raise ValueError('artifact mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        payload=z.read('QryptPath-MSP-pilot-dpapi-win-x64.zip')
        inventory=json.loads(z.read('RUNTIME-INVENTORY.json'))
    if sha(payload)!=PAYLOAD_SHA:raise ValueError('payload mismatch')
    expected={r['path']:r for r in inventory['files']}
    if len(expected)!=1018:raise ValueError('inventory mismatch')
    kept={};removed={}
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        for member in z.infolist():
            if member.is_dir():continue
            name=member.filename.replace('\\','/')
            if not name.startswith(ROOT):raise ValueError('unexpected root')
            p=name[len(ROOT):]
            if not p or '..' in PurePosixPath(p).parts or p in kept or p in removed:raise ValueError('invalid path')
            data=z.read(member)
            row=expected[p]
            if row['bytes']!=len(data) or row['sha256']!=sha(data):raise ValueError('file mismatch')
            (removed if SYSTEM_DLL.fullmatch(p) else kept)[p]=data
    if set(expected)!=set(kept)|set(removed):raise ValueError('inventory coverage')
    for name in ('_internal/ucrtbase.dll','_internal/VCRUNTIME140.dll'):
        if name not in removed:raise ValueError('system component absent')
    additions={'runtime-notices/OpenSSL-3.0.16-LICENSE.txt':Path(notice).read_bytes(),
               'WINDOWS-PREREQUISITES.txt':Path(readme).read_bytes()}
    if set(additions)&set(kept):raise ValueError('unexpected replacement')
    kept.update(additions)
    with zipfile.ZipFile(destination,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p,data in sorted(kept.items()):
            item=zipfile.ZipInfo(ROOT+p,date_time=(2026,12,5,0,0,0))
            item.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(item,data)
    with zipfile.ZipFile(destination) as z:
        if len(z.namelist())!=len(kept):raise ValueError('new archive count')
        for p,data in kept.items():
            if z.read(ROOT+p)!=data:raise ValueError('new archive mismatch')
    info=dict(schema='qryptpath-system-runtime-profile-1',source_payload_sha256=PAYLOAD_SHA,
              payload_sha256=sha(Path(destination).read_bytes()),original_files=len(expected),
              removed=[dict(path=p,bytes=len(d),sha256=sha(d)) for p,d in sorted(removed.items())],
              added=sorted(additions),retained_original_files=len(expected)-len(removed),
              files=[dict(path=p,bytes=len(d),sha256=sha(d)) for p,d in sorted(kept.items())],
              license_review_complete=False,windows10_clean_qualified=False)
    with Path(receipt).open('x',encoding='utf-8') as f:json.dump(info,f,indent=2,sort_keys=True)
    print('SYSTEM_RUNTIME_PROFILE',len(removed),len(kept),info['payload_sha256'])

if __name__=='__main__':
    if len(sys.argv)!=6:raise SystemExit(2)
    derive(*sys.argv[1:])
