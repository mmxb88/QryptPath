"""Read-only preflight for the original experimental QryptPath archives."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import zipfile

PACKAGES = {
    'client': ('f0d61d2e0dc32ae5491f604b72eec42a06f880b02bbf4a12d046885dda8bac60', 73, 'QryptPath-MSP-Client.exe'),
    'server': ('2d2dd816617c4499d4a452f782878ae3463291b3f894c203dd797604979bed52', 92, 'QryptPath-MSP-Server.exe'),
}
MAX_ARCHIVE = 64 * 1024 * 1024
MAX_EXPANDED = 256 * 1024 * 1024


def inspect_archive(path, role):
    expected, count, executable = PACKAGES[role]
    path = Path(path)
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400 or s.st_size > MAX_ARCHIVE:
        raise ValueError('regular bounded archive required')
    with path.open('rb') as stream:
        raw = stream.read(MAX_ARCHIVE + 1)
    if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != expected:
        raise ValueError('original archive SHA-256 mismatch')
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        names = set()
        if len(entries) != count or sum(e.file_size for e in entries) > MAX_EXPANDED:
            raise ValueError('archive layout mismatch')
        for e in entries:
            p = PurePosixPath(e.filename)
            if (p.is_absolute() or '..' in p.parts or '\\' in e.filename or ':' in e.filename
                    or e.is_dir() or e.filename.casefold() in names
                    or stat.S_ISLNK(e.external_attr >> 16)):
                raise ValueError('unsafe archive member')
            names.add(e.filename.casefold())
        if executable.casefold() not in names or z.testzip() is not None:
            raise ValueError('executable missing or CRC mismatch')
        if role == 'client':
            m = json.loads(z.read('MANIFEST.json'))
            declared = {f['path'] for f in m['files']}
            if (m['source_commit'] != '3bb423ea5712e9b775a6308719d8d628cbbf8d29'
                    or len(declared) != 72 or len(m['files']) != 72
                    or declared != set(z.namelist()) - {'MANIFEST.json'}):
                raise ValueError('client manifest mismatch')
            for f in m['files']:
                data = z.read(f['path'])
                if len(data) != f['size'] or hashlib.sha256(data).hexdigest() != f['sha256']:
                    raise ValueError('client member mismatch')
    return dict(role=role, archive_sha256=expected, archive_bytes=len(raw), files=count, integrity='verified')


def preflight(client, server):
    return dict(schema='qryptpath-v8-install-preflight-1', packages=[inspect_archive(client, 'client'), inspect_archive(server, 'server')], installation_authorized=False, executed=False, prerequisites=['native Windows x64 GUI and SCM qualification', 'complete redistribution review', 'reviewed installer and explicit authorization'], status='blocked-pending-qualification')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('client', type=Path)
    p.add_argument('server', type=Path)
    args = p.parse_args()
    try:
        print(json.dumps(preflight(args.client, args.server), indent=2))
    except (ValueError, OSError, KeyError, TypeError, zipfile.BadZipFile) as exc:
        p.exit(2, 'Preflight refused: ' + type(exc).__name__ + '\n')


if __name__ == '__main__':
    main()
