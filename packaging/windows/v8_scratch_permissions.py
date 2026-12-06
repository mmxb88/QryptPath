"""Bounded temporary I/O rehearsal, not Windows ACL or installation admission."""
import os
from pathlib import Path
import secrets
import tempfile

from v8_environment_probe import probe


def _exercise(root):
    marker = root / 'probe.bin'
    token = secrets.token_bytes(32)
    with marker.open('xb') as stream:
        stream.write(token)
        stream.flush()
        os.fsync(stream.fileno())
    if marker.read_bytes() != token:
        raise OSError('temporary readback mismatch')
    marker.unlink()
    if marker.exists():
        raise OSError('temporary deletion not confirmed')


def check_scratch(directory=None):
    """Exercise only a newly created directory, then remove it; never change ACLs."""
    base = Path(os.path.abspath(directory if directory is not None else tempfile.gettempdir()))
    info = probe(base)
    if not info['scratch_space_sufficient']:
        raise OSError('insufficient temporary space')
    with tempfile.TemporaryDirectory(prefix='qryptpath-io-', dir=base) as name:
        root = Path(name)
        _exercise(root)
    if root.exists() or root.is_symlink():
        raise OSError('temporary directory cleanup not confirmed')
    return {
        'schema': 'qryptpath-scratch-permissions-1',
        'temporary_create_read_delete_verified': True,
        'cleanup_confirmed': True,
        'installation_permissions_verified': False,
        'windows_acl_verified': False,
        'service_registration_authorized': False,
        'installation_authorized': False,
    }
