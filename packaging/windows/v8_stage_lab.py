"""Temporary package staging rehearsal only; never install or launch binaries."""
import hashlib
import io
from pathlib import Path, PurePosixPath
import stat
import tempfile
import zipfile
from v8_install_preflight import PACKAGES, MAX_ARCHIVE, MAX_EXPANDED


def _snapshot(path, role):
    path = Path(path)
    s = path.lstat()
    if not stat.S_ISREG(s.st_mode) or getattr(s, 'st_file_attributes', 0) & 0x400 or s.st_size > MAX_ARCHIVE:
        raise ValueError('regular bounded archive required')
    with path.open('rb') as f:
        raw = f.read(MAX_ARCHIVE + 1)
    if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != PACKAGES[role][0]:
        raise ValueError('original archive digest mismatch')
    return raw


def _write_member(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as f:
        f.write(data)
    if hashlib.sha256(path.read_bytes()).digest() != hashlib.sha256(data).digest():
        raise ValueError('staged member readback mismatch')


def _stage(raw, role, root):
    _, count, exe = PACKAGES[role]
    root.mkdir()
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        entries = z.infolist()
        if len(entries) != count or sum(e.file_size for e in entries) > MAX_EXPANDED:
            raise ValueError('unexpected archive layout')
        names = set()
        for e in entries:
            p = PurePosixPath(e.filename)
            if (p.is_absolute() or not p.parts or '..' in p.parts or '\\' in e.filename or ':' in e.filename
                    or e.is_dir() or e.filename.casefold() in names or stat.S_ISLNK(e.external_attr >> 16)):
                raise ValueError('unsafe archive member')
            names.add(e.filename.casefold())
        if exe.casefold() not in names:
            raise ValueError('executable missing')
        for e in entries:
            _write_member(root.joinpath(*PurePosixPath(e.filename).parts), z.read(e))
        if len([p for p in root.rglob('*') if p.is_file()]) != count:
            raise ValueError('staged file count mismatch')
    return count


def rehearse(client, server):
    """Verify the exact bytes being staged; remove the private scratch tree on exit."""
    snapshots = {role: _snapshot(path, role) for role, path in (('client', client), ('server', server))}
    with tempfile.TemporaryDirectory(prefix='qryptpath-stage-') as scratch:
        root = Path(scratch)
        counts = {role: _stage(raw, role, root / role) for role, raw in snapshots.items()}
    if root.exists():
        raise OSError('scratch cleanup not confirmed')
    return dict(schema='qryptpath-stage-rehearsal-1', files=counts, cleanup_confirmed=True,
                installation_authorized=False, executed=False)
