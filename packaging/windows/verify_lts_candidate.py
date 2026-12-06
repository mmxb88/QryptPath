"""Fail-closed integrity gate for a retained LTS Windows candidate, not release authorization."""
import hashlib
import io
import json
import re
import stat
import zipfile
from pathlib import Path, PurePosixPath

PAYLOAD='QryptPath-MSP-pilot-lts-win-x64.zip'
ROOT='QryptPath/'
SOURCE='2f4cebd321f18aab4062c6930108303ebe0220d0'
REQUIRED_NOTICES={
    'SQLCipher-4.21.0-LICENSE.txt','rotki-pysqlcipher3-LICENSE.txt',
    'OpenSSL-3.5.10-LICENSE.txt','OpenSSL-3.5.9-LICENSE.txt',
    'CPython-3.14.10-LICENSE.txt','PyInstaller-6.22.3-COPYING.txt',
    'Tcl-9.0.4-license.terms','Tk-9.0.4-license.terms','mpdecimal-4.0.0-COPYRIGHT.txt',
    'zlib-ng-2.2.4-LICENSE.md','zstd-1.5.7-LICENSE.txt','bzip2-1.0.8-LICENSE.txt',
    'libffi-3.4.4-LICENSE.txt','xz-5.2.5-COPYING.txt','SQLite-3.50.4-LICENSE.md',
}
SYSTEM_DLL=re.compile(r'(api-ms-win-(core|crt)-[a-z0-9-]+|ucrtbase|vcruntime140(_1)?)\.dll',re.I)
MAX_ARCHIVE=128*1024*1024

def require(condition,message):
    if not condition:raise ValueError(message)

def sha(data):return hashlib.sha256(data).hexdigest()

def read_zip(z,root=''):
    result={}
    size=0
    seen=set()
    for m in z.infolist():
        name=m.filename.replace('\\','/')
        require(name.startswith(root),'unexpected archive root')
        p=name[len(root):]
        require(not stat.S_ISLNK(m.external_attr >> 16),'symlink in archive')
        if m.is_dir():continue
        parts=p.split('/')
        require(p and all(x not in ('','.','..') and ':' not in x and '\x00' not in x and not x.endswith((' ','.')) for x in parts),'unsafe path')
        require(p.casefold() not in seen,'duplicate path')
        seen.add(p.casefold())
        size+=m.file_size
        require(size<=MAX_ARCHIVE and len(result)<10000,'archive limit')
        result[p]=z.read(m)
    return result

def verify(path,outer_sha):
    with Path(path).open('rb') as f:raw=f.read(MAX_ARCHIVE+1)
    require(len(raw)<=MAX_ARCHIVE and sha(raw)==outer_sha,'artifact digest mismatch')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:outer=read_zip(z)
    payload=outer[PAYLOAD]
    expected_sha=outer['SHA256SUMS.txt'].decode('utf-8-sig').strip()
    require(expected_sha==sha(payload)+'  '+PAYLOAD,'payload digest mismatch')
    inventory=json.loads(outer['RUNTIME-INVENTORY.json'])
    smoke=json.loads(outer['EXE-SMOKE.json'])
    collection=json.loads(outer['FROZEN-COLLECTION.json'])
    require(inventory['schema']=='qryptpath-windows-runtime-inventory-1','inventory schema')
    require(inventory['python'].split()[0]=='3.14.10','Python inventory version')
    require(inventory['python_openssl'].startswith('OpenSSL 3.5.9 '),'Python inventory crypto')
    require(inventory['sqlcipher']=='4.21.0 community' and inventory['sqlcipher_provider_version'].startswith('OpenSSL 3.5.10 '),'SQLCipher inventory crypto')
    require(inventory['build_distributions'].get('rotki-pysqlcipher3')=='2026.12.1','driver identity')
    for k in ('frozen','collector_bundled','html_export','encrypted_workspace','wrong_key_refused','workspace_widgets','dpapi_key','backup_restore','session_lock'):
        require(smoke.get(k) is True,'missing smoke '+k)
    require(smoke.get('profile')=='synthetic-desktop-smoke' and smoke.get('assets')==5 and smoke.get('vulnerable')==2,'synthetic smoke')
    require(smoke.get('python_version')=='3.14.10' and smoke.get('python_openssl')==inventory['python_openssl'] and smoke.get('sqlcipher_version')==inventory['sqlcipher'] and smoke.get('sqlcipher_provider_version')==inventory['sqlcipher_provider_version'],'runtime disagreement')
    require(collection.get('profile')=='frozen-local-read-only' and collection.get('scope')=='LocalMachine/Root' and type(collection.get('total')) is int and collection['total']>0 and collection.get('no_overwrite') is True,'collection evidence')
    with zipfile.ZipFile(io.BytesIO(payload)) as z:files=read_zip(z,ROOT)
    rows=inventory['files']
    expected={r['path']:r for r in rows}
    require(len(rows)==len(expected)==len(files) and set(expected)==set(files),'inventory mismatch')
    for p,data in files.items():
        require(len(data)==expected[p]['bytes'] and sha(data)==expected[p]['sha256'],'file digest mismatch '+p)
        require(not SYSTEM_DLL.fullmatch(PurePosixPath(p).name),'forbidden bundled system DLL')
    require(files['SOURCE-COMMIT.txt'].decode('utf-8-sig').strip()==SOURCE,'source mismatch')
    require(bool(files['QryptPath.exe']) and bool(files['WINDOWS-PREREQUISITES.txt']) and bool(files['LICENSE-QryptPath.txt']),'missing payload documentation')
    for n in REQUIRED_NOTICES:require(bool(files.get('runtime-notices/'+n)),'missing notice '+n)
    return dict(schema='qryptpath-lts-release-preflight-1',artifact_sha256=outer_sha,
                payload_sha256=sha(payload),source=SOURCE,files=len(files),notices=len(REQUIRED_NOTICES),
                integrity_verified=True,frozen_evidence_verified=True,license_review_complete=False,
                commercial_release_authorized=False,permanent_release_published=False)

if __name__=='__main__':
    import sys
    if len(sys.argv)!=4:raise SystemExit(2)
    receipt=verify(sys.argv[1],sys.argv[2])
    with Path(sys.argv[3]).open('x',encoding='utf-8') as f:json.dump(receipt,f,indent=2,sort_keys=True)
    print('LTS_PREFLIGHT',json.dumps(receipt,sort_keys=True))
