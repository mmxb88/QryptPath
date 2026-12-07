"""Alpha 5.4 local build: separate verified wheel acquisition and offline compilation.

No installation of a Windows service, account, key or database. No third-party
binary redistribution. The output remains an unsigned synthetic lab service.
Use a trusted copy of this script and assemble.py, outside the input archive.
"""
import argparse,hashlib,json,os,re,subprocess,sys,sysconfig,urllib.request,venv,zipfile
from pathlib import Path
import assemble

SOURCE_SHA='4ba33d5c021ae027fbc6b717a9c9af9fab7a381c4c9ee4af47e09006a036e1a1'
SQL_SHA='159798fd6bd19267934c40d25e78ca2934c74ae19bbb1856a8455003e8b37345'
PINS={'rotki-pysqlcipher3':'2026.12.1','pyinstaller':'6.22.3',
      'pyinstaller-hooks-contrib':'2026.10','altgraph':'0.17.5','packaging':'26.4',
      'pefile':'2024.8.26','pywin32-ctypes':'0.2.3','setuptools':'84.2.1'}
HEX=re.compile(r'[0-9a-f]{64}\Z')
WHEEL=re.compile(r'[A-Za-z0-9_.-]+\.whl\Z')

def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def ordinary(p):
    s=p.lstat()
    if not p.is_file() or p.is_symlink() or s.st_nlink!=1 or getattr(s,'st_file_attributes',0)&0x400:
        raise ValueError('ordinary single-link file required')
    return p

def new_dir(p):
    p=Path(p).absolute()
    for parent in p.parents:
        if not parent.is_dir() or parent.is_symlink() or getattr(parent.lstat(),'st_file_attributes',0)&0x400:
            raise ValueError('ordinary existing parent required')
    p.mkdir()
    return p

def platform_check():
    if sys.platform!='win32' or sys.version_info[:3]!=(3,14,10) or sysconfig.get_platform()!='win-amd64':
        raise ValueError('CPython 3.14.10 Windows x64 required')

def command(args,cwd=None,env=None):
    subprocess.run([str(a) for a in args],cwd=cwd,env=env,check=True,timeout=600)

def pip(python,*args):
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(('PIP_','PYTHON'))}
    env['PIP_CONFIG_FILE']=os.devnull
    command([python,'-I','-m','pip','--isolated','--disable-pip-version-check','--no-input',*args],env=env)

def metadata(name,version):
    url=f'https://pypi.org/pypi/{name}/{version}/json'
    with urllib.request.urlopen(url,timeout=30) as r:
        if r.geturl()!=url:raise ValueError('unexpected metadata redirect')
        raw=r.read(4*1024*1024+1)
    if len(raw)>4*1024*1024:raise ValueError('metadata capacity exceeded')
    data=json.loads(raw)
    if data['info']['version']!=version or re.sub(r'[-_.]+','-',data['info']['name']).lower()!=name:
        raise ValueError('published package identity mismatch')
    return data

def acquire(folder):
    platform_check()
    p=new_dir(folder)
    records={}
    for name,version in PINS.items():
        before=set(p.iterdir())
        pip(sys.executable,'download','--index-url','https://pypi.org/simple','--only-binary=:all:',
            '--no-deps','--no-cache-dir','--dest',p,f'{name}=={version}')
        added=set(p.iterdir())-before
        if len(added)!=1:raise ValueError('exactly one wheel required')
        w=ordinary(added.pop())
        if not WHEEL.fullmatch(w.name):raise ValueError('wheel filename refused')
        data=metadata(name,version)
        matches=[u for u in data['urls'] if u['filename']==w.name and u['packagetype']=='bdist_wheel' and not u.get('yanked')]
        digest=sha(w)
        if len(matches)!=1 or matches[0]['digests']['sha256']!=digest or matches[0]['size']!=w.stat().st_size:
            raise ValueError('official wheel digest mismatch')
        if name=='rotki-pysqlcipher3' and digest!=SQL_SHA:raise ValueError('qualified SQLCipher wheel mismatch')
        records[name]=dict(version=version,filename=w.name,sha256=digest,bytes=w.stat().st_size)
    lock=p/'wheel-lock.json'
    lock.write_bytes(assemble.canonical(dict(schema=1,platform='win-amd64',python='3.14.10',wheels=records)))
    print('ALPHA54_WHEEL_LOCK sha256='+sha(lock)+' wheels='+str(len(records)),flush=True)
    for name,r in records.items():print('WHEEL '+name+' '+r['filename']+' '+r['sha256'],flush=True)

def wheel_lock(folder,expected):
    p=Path(folder).absolute()
    if not p.is_dir() or p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400:
        raise ValueError('ordinary wheelhouse required')
    f=ordinary(p/'wheel-lock.json')
    if not HEX.fullmatch(expected) or f.stat().st_size>32768 or sha(f)!=expected:
        raise ValueError('independent wheel-lock digest mismatch')
    d=json.loads(f.read_bytes())
    if set(d)!= {'schema','platform','python','wheels'} or (d['schema'],d['platform'],d['python'])!=(1,'win-amd64','3.14.10'):
        raise ValueError('wheel lock context mismatch')
    rows=d['wheels']
    if set(rows)!=set(PINS):raise ValueError('wheel lock package set mismatch')
    names={'wheel-lock.json'};requirements=[]
    for name,version in sorted(PINS.items()):
        r=rows[name]
        if set(r)!= {'version','filename','sha256','bytes'} or r['version']!=version or not WHEEL.fullmatch(r['filename']) or not HEX.fullmatch(r['sha256']):
            raise ValueError('wheel lock record refused')
        if r['filename'] in names:raise ValueError('duplicate wheel')
        names.add(r['filename'])
        w=ordinary(p/r['filename'])
        if type(r['bytes']) is not int or not 0<r['bytes']<=128*1024*1024 or w.stat().st_size!=r['bytes'] or sha(w)!=r['sha256']:
            raise ValueError('wheel bytes mismatch')
        if name=='rotki-pysqlcipher3' and r['sha256']!=SQL_SHA:raise ValueError('qualified SQLCipher wheel mismatch')
        requirements.append(f"{name}=={version} --hash=sha256:{r['sha256']}")
    if {x.name for x in p.iterdir()}!=names:raise ValueError('unexpected wheelhouse entry')
    return p,'\n'.join(requirements)+'\n'

def build(archive,folder,expected,out):
    platform_check()
    archive=ordinary(Path(archive).absolute())
    assemble.verify(archive,SOURCE_SHA)
    wheels,requirements=wheel_lock(folder,expected)
    out=new_dir(out)
    src=out/'source';src.mkdir()
    with zipfile.ZipFile(archive) as z:z.extractall(src)
    lock=out/'requirements-locked.txt';lock.write_text(requirements,encoding='ascii')
    env=out/'build-env'
    venv.EnvBuilder(with_pip=True).create(env)
    python=env/'Scripts'/'python.exe'
    pip(python,'install','--no-index','--find-links',wheels,'--only-binary=:all:',
        '--require-hashes','--no-deps','-r',lock)
    pip(python,'check')
    command([python,'-I','-c',"from sqlcipher3 import dbapi2; d=dbapi2.connect(':memory:'); v=d.execute('PRAGMA cipher_version').fetchone(); assert v and v[0].startswith('4.'); print('SQLCIPHER',v[0])"])
    command([python,'-I','-m','PyInstaller','--noconfirm','--clean','--onedir','--console',
             '--noupx','--name','QryptPath-MSP-Server','--paths','.',
             '--collect-all','sqlcipher3','--copy-metadata','rotki-pysqlcipher3',
             'packaging/windows/msp_alpha5_lab_launcher.py'],cwd=src)
    dist=src/'dist'/'QryptPath-MSP-Server'
    exe=ordinary(dist/'QryptPath-MSP-Server.exe')
    command([exe,'--help'],cwd=dist)
    files={}
    for p in sorted(dist.rglob('*')):
        if p.is_dir():
            if p.is_symlink() or getattr(p.lstat(),'st_file_attributes',0)&0x400:raise ValueError('linked build directory')
            continue
        ordinary(p)
        files[p.relative_to(dist).as_posix()]=dict(bytes=p.stat().st_size,sha256=sha(p))
    receipt=dict(schema=1,kind='unsigned-local-synthetic-build',source_sha256=SOURCE_SHA,
                 wheel_lock_sha256=expected,files=files)
    report=out/'build-receipt.json';report.write_bytes(assemble.canonical(receipt))
    print(f'ALPHA54_LOCAL_BUILD_OK files={len(files)} receipt_sha256={sha(report)} service_installed=false',flush=True)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    s=p.add_subparsers(dest='action',required=True)
    a=s.add_parser('acquire');a.add_argument('wheelhouse',type=Path)
    v=s.add_parser('verify-wheels');v.add_argument('wheelhouse',type=Path);v.add_argument('--lock-sha256',required=True)
    b=s.add_parser('build');b.add_argument('archive',type=Path);b.add_argument('wheelhouse',type=Path);b.add_argument('--lock-sha256',required=True);b.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.action=='acquire':acquire(a.wheelhouse)
    elif a.action=='verify-wheels':
        wheel_lock(a.wheelhouse,a.lock_sha256);print('ALPHA54_WHEELS_VERIFIED',flush=True)
    else:build(a.archive,a.wheelhouse,a.lock_sha256,a.output)
if __name__=='__main__':main()
