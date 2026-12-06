"""Verify exact retained experimental Windows archives before SCM acceptance."""
import hashlib
import json
import zipfile
from pathlib import Path

ITEMS = (
    ('client.zip', 'f0d61d2e0dc32ae5491f604b72eec42a06f880b02bbf4a12d046885dda8bac60', 'QryptPath-MSP-Client'),
    ('server.zip', '2d2dd816617c4499d4a452f782878ae3463291b3f894c203dd797604979bed52', 'QryptPath-MSP-Server'),
)

def verify():
    for archive, digest, name in ITEMS:
        actual = hashlib.sha256(Path(archive).read_bytes()).hexdigest()
        assert actual == digest, (name, actual)
        root = Path('dist') / name
        assert not root.exists(), 'fresh extraction required'
        with zipfile.ZipFile(archive) as z:
            entries = z.infolist()
            names = [e.filename for e in entries]
            assert len(names) == len(set(names)), 'duplicate archive entries'
            for entry in entries:
                p = Path(entry.filename)
                assert not p.is_absolute() and not p.drive and '..' not in p.parts
                assert '\\' not in entry.filename and ':' not in entry.filename
            z.extractall(root)
        assert (root / (name + '.exe')).is_file()
        print('EXACT_ARCHIVE_OK', name, actual, flush=True)
        if name.endswith('Client'):
            m = json.loads((root / 'MANIFEST.json').read_text(encoding='utf-8'))
            assert m['source_commit'] == '3bb423ea5712e9b775a6308719d8d628cbbf8d29'
            declared = {f['path'] for f in m['files']}
            assert len(declared) == len(m['files']) == 72
            actual_paths = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file()} - {'MANIFEST.json'}
            assert declared == actual_paths
            for f in m['files']:
                p = root / f['path']
                assert p.stat().st_size == f['size']
                assert hashlib.sha256(p.read_bytes()).hexdigest() == f['sha256']
            print('CLIENT_MANIFEST_OK files=72', flush=True)

if __name__ == '__main__':
    verify()
