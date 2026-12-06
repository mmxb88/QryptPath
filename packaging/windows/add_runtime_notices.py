"""Add license notices to exact tested system-runtime archive; no executable changes."""
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path,PurePosixPath

OUTER='a1e468f677db98a038685dcd273f760e32b4bc147c80601a8aa7731f49d363cf'
INNER='b1513829771c85cae659390769a4ec6fb50b2423a86504672028a31611d96249'
ROOT='QryptPath/'
REQUIRED=('CPython-3.12.10-LICENSE.txt','Tcl-8.6.15-license.terms','Tk-8.6.15-license.terms','libffi-3.4.4-LICENSE.txt','bzip2-1.0.8-LICENSE.txt','zlib-1.3.1-README.txt','xz-5.2.5-COPYING.txt','SQLite-3.49.1-LICENSE.md','libmpdec-license.txt','CPython-decimal-license.txt')

def sha(b):return hashlib.sha256(b).hexdigest()

def main(archive,notices,dest,receipt):
    raw=Path(archive).read_bytes()
    if sha(raw)!=OUTER:raise ValueError('outer digest')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        payload=z.read('QryptPath-MSP-system-runtime-win-x64.zip')
        manifest=json.loads(z.read('DERIVATION.json'))
    if sha(payload)!=INNER:raise ValueError('inner digest')
    expected={r['path']:r for r in manifest['files']}
    if len(expected)!=976:raise ValueError('inventory count')
    files={}
    with zipfile.ZipFile(io.BytesIO(payload)) as z:
        for m in z.infolist():
            if m.is_dir():continue
            n=m.filename
            if not n.startswith(ROOT) or '\\' in n or '..' in PurePosixPath(n).parts:raise ValueError('path')
            p=n[len(ROOT):]
            if p in files or p not in expected:raise ValueError('duplicate/unknown')
            data=z.read(m)
            if len(data)!=expected[p]['bytes'] or sha(data)!=expected[p]['sha256']:raise ValueError('file hash')
            files[p]=data
    if set(files)!=set(expected):raise ValueError('missing files')
    additions={}
    for name in REQUIRED:
        p='runtime-notices/'+name
        if p in files:raise ValueError('collision')
        data=(Path(notices)/name).read_bytes()
        if not data:raise ValueError('empty notice')
        additions[p]=data
    files.update(additions)
    with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for p,data in sorted(files.items()):
            info=zipfile.ZipInfo(ROOT+p,date_time=(2026,12,5,0,0,0))
            info.compress_type=zipfile.ZIP_DEFLATED
            z.writestr(info,data)
    with zipfile.ZipFile(dest) as z:
        if len(z.namelist())!=len(files):raise ValueError('count')
        for p,data in files.items():
            if z.read(ROOT+p)!=data:raise ValueError('repack mismatch')
    report=dict(source_sha256=INNER,package_sha256=sha(Path(dest).read_bytes()),retained=976,
                added=len(additions),files=[dict(path=p,bytes=len(d),sha256=sha(d)) for p,d in sorted(files.items())],
                executable_changed=False,license_review_complete=False,commercial_release_authorized=False)
    with Path(receipt).open('x',encoding='utf-8') as f:json.dump(report,f,sort_keys=True,indent=2)
    print('NOTICE_PACKAGE',report['retained'],report['added'],report['package_sha256'])

if __name__=='__main__':
    if len(sys.argv)!=5:raise SystemExit(2)
    main(*sys.argv[1:])
