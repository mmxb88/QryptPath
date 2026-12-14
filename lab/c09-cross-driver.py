"""Cold-process compatibility of authentic native drivers on disposable encrypted copies."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

CODE = r"""
import sys
from sqlcipher3 import dbapi2 as d
mode, path = sys.argv[1:]
with d.connect(path) as c:
    c.execute("PRAGMA key = 'QryptPath-C09-cross-driver-fiction-only'")
    if mode == 'create':
        c.execute('CREATE TABLE fixture(v TEXT)')
        c.execute('INSERT INTO fixture VALUES (?)', ('C09-only',))
    elif mode == 'write':
        if c.execute('SELECT v FROM fixture').fetchall() != [('C09-only',)]: raise SystemExit(8)
        c.execute('UPDATE fixture SET v=?',('C09-transition',))
    elif mode == 'backup':
        c.execute('ATTACH DATABASE ? AS checkpoint KEY ?', (path+'.backup','QryptPath-C09-cross-driver-fiction-only'))
        c.execute("SELECT sqlcipher_export('checkpoint')").fetchone()
        c.execute('DETACH DATABASE checkpoint')
    elif mode == 'read':
        if c.execute('SELECT v FROM fixture').fetchall() != [('C09-transition',)]: raise SystemExit(9)
        if c.execute('PRAGMA integrity_check').fetchall() != [('ok',)]: raise SystemExit(10)
    else: raise SystemExit(2)
    print(c.execute('PRAGMA cipher_version').fetchone(),
          c.execute('PRAGMA cipher_provider_version').fetchone(),
          c.execute('PRAGMA cipher_page_size').fetchone(),
          c.execute('PRAGMA kdf_iter').fetchone(),
          c.execute('PRAGMA cipher_kdf_algorithm').fetchone(),
          c.execute('PRAGMA cipher_hmac_algorithm').fetchone())
"""
def main(root):
    root=Path(root).resolve()
    a=root/'baseline-A'
    drivers={'A':a,'B':root/'B/wrapper/probe','C':root/'C/wrapper/probe'}
    def call(label, mode, path):
        env=dict(os.environ,PYTHONPATH=str(drivers[label]))
        subprocess.run([sys.executable,'-P','-B','-c',CODE,mode,str(path)],check=True,env=env,cwd=path.parent)
    with tempfile.TemporaryDirectory(prefix='c09-cross-driver-') as temp:
        for label in ('B','C'):
            p=Path(temp)/(label+'.sqlite')
            call('A','create',p)
            call(label,'write',p)
            call(label,'backup',p)
            call('A','read',p)
            call('A','read',Path(str(p)+'.backup'))
            print('CROSS_DRIVER_PASS',label,flush=True)

if __name__=='__main__': main(sys.argv[1])
