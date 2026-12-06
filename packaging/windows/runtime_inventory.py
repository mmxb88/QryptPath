"""Inventory the exact Windows runtime for distribution review, not a legal clearance."""
import hashlib
import importlib.metadata as metadata
import json
import platform
import ssl
import sys
from pathlib import Path
from sqlcipher3 import dbapi2


def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(1024*1024),b''):h.update(chunk)
    return h.hexdigest()


def report(dist):
    root=Path(dist).resolve()
    if not (root/'QryptPath.exe').is_file():raise ValueError('frozen payload required')
    db=dbapi2.connect(':memory:')
    try:
        db.execute("PRAGMA key = 'synthetic-not-a-real-key'")
        db.execute('CREATE TABLE probe(x)')
        cipher=db.execute('PRAGMA cipher_version').fetchone()
        provider=db.execute('PRAGMA cipher_provider').fetchone()
        provider_version=db.execute('PRAGMA cipher_provider_version').fetchone()
    finally:db.close()
    if not cipher or not provider or not provider_version:raise ValueError('crypto provider not identified')
    files=[]
    for p in sorted(root.rglob('*')):
        if p.is_symlink():raise ValueError('unexpected symlink')
        if p.is_file():
            files.append(dict(path=p.relative_to(root).as_posix(),bytes=p.stat().st_size,sha256=digest(p)))
    return dict(schema='qryptpath-windows-runtime-inventory-1',platform=platform.platform(),
                python=sys.version,python_openssl=ssl.OPENSSL_VERSION,
                sqlcipher=cipher[0],sqlcipher_provider=provider[0],
                sqlcipher_provider_version=provider_version[0],
                build_distributions={d.metadata['Name']:d.version for d in metadata.distributions()},
                files=files,license_review_complete=False,independent_provenance_verified=False)


if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit(2)
    result=report(sys.argv[1])
    with Path(sys.argv[2]).open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True)
    print('RUNTIME_INVENTORY',len(result['files']),result['sqlcipher'],result['sqlcipher_provider'],result['sqlcipher_provider_version'],result['python_openssl'])
