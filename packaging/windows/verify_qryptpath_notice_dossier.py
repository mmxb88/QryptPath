"""Verify the exact Security R1 notice dossier; does not authorize distribution."""
import hashlib
import json
import sys
import zipfile
from pathlib import Path, PurePosixPath

EXPECTED = '34f16ebd083e43c386160cec688b06a5f586d058d5a25576f2663ff935161334'
SOURCE = 'c78f3c0aaa89136de55a70b22ec264bbe13de1af'

def require(condition, message):
    if not condition:
        raise ValueError(message)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def verify(path):
    p = Path(path)
    require(p.stat().st_size <= 16*1024*1024, 'archive capacity')
    require(sha(p.read_bytes()) == EXPECTED, 'dossier digest mismatch')
    with zipfile.ZipFile(p) as z:
        members = z.infolist()
        names = {m.filename for m in members}
        require(len(members) == len(names) == 123, 'archive member coverage')
        for m in members:
            n = PurePosixPath(m.filename)
            require(not n.is_absolute() and '..' not in n.parts and '\\' not in m.filename and ':' not in m.filename and not m.is_dir() and m.file_size <= 8*1024*1024, 'unsafe member')
        require(sum(m.file_size for m in members) <= 16*1024*1024, 'expanded capacity')
        def read(n): return z.read(n)
        def doc(n): return json.loads(read(n))
        manifest = doc('NOTICE-MANIFEST.json')
        require(manifest['source'] == SOURCE and manifest['notice_count'] == 113 and manifest['redistribution_authorized'] is False and manifest['license_review_complete'] is False, 'manifest scope')
        rows = {r['path']: r for r in manifest['notices']}
        require(len(rows) == 113 and set(rows) == {n for n in names if n.startswith('notices/')}, 'notice coverage')
        for n,r in rows.items():
            raw = read(n)
            require(len(raw) == r['bytes'] and sha(raw) == r['sha256'], 'notice mismatch: '+n)
        base = 'evidence/security-refresh/'
        native = doc(base+'redistribution-review.json')
        runtime = doc(base+'system-runtime.json')
        portable = doc(base+'portable-candidate.json')
        require(all(d['source']==SOURCE and d['redistribution_authorized'] is False for d in (native,runtime,portable)), 'build scope')
        rh = sha(read(base+'system-runtime.json'))
        require(native['system_runtime_sha256']==portable['system_runtime_report_sha256']==rh, 'system-runtime binding')
        require(native['requirements_sha256']==sha(read(base+'requirements-locked.txt')), 'lock binding')
        require(native['retained_files']==runtime['retained'] and len(runtime['retained'])==portable['files']==48, 'package inventory binding')
        require(sum(r['size'] for r in runtime['retained'].values())==portable['uncompressed_bytes'], 'package size binding')
        expected = {}
        for n,w in native['wheels'].items():
            for r in w['notices']: expected['notices/wheels/'+n+'/'+r['file']]=r['sha256']
        for r in native['repository_notice_candidates']: expected['notices/repository/'+r['file']]=r['sha256']
        rust = doc('evidence/upstream/rust-notice-review.json')
        require(len(rust['registry_components'])==33 and not rust['missing_notice_candidates'], 'Rust coverage')
        for c in rust['registry_components']:
            for r in c['notices']: expected['notices/rust/'+r['file']]=r['sha256']
        expected['notices/openssl/OpenSSL-4.1.1-LICENSE.txt']=rust['openssl_license_sha256']
        require(expected == {n:r['sha256'] for n,r in rows.items()}, 'notice-to-origin binding')
        components = doc('evidence/upstream/component-review.json')
        require(components['wheel_sha256']==native['wheels']['cryptography']['sha256'], 'cryptography wheel binding')
        for r in components['reports']:
            require(sha(read('evidence/upstream/'+r['name']))==r['sha256'], 'SBOM binding')
    return dict(archive_sha256=EXPECTED, notices=113, package_files=48, rust_crates=33, evidence_bound=True, legal_review_complete=False, redistribution_authorized=False)

if __name__ == '__main__':
    print(json.dumps(verify(sys.argv[1]),sort_keys=True))
