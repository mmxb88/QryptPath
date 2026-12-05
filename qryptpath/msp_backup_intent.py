"""Authenticated prepublication receipt in a separately protected directory."""
import hashlib
import hmac
import json
import os
import secrets
import stat
import sys
from contextlib import contextmanager
from .msp_backup_publish import NAME
from .msp_backup_recover import TEMP, DIGEST, recover
from .msp_backup_workflow import create
from .msp_sqlite import encode
from .msp_witness import validate

MAX_RECEIPT = 4096


@contextmanager
def _directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
            raise PermissionError('private owned directory required')
        yield fd
    finally:
        os.close(fd)


def _scope(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context):
    if sys.platform != 'linux' or type(name) is not str or not NAME.fullmatch(name):
        raise ValueError('invalid backup destination')
    keys = (state_key, backup_key, receipt_key)
    if any(type(k) is not bytes or len(k) != 32 for k in keys) or len(set(keys)) != 3:
        raise ValueError('three distinct 32-byte keys required')
    if type(context) is not bytes or not 1 <= len(context) <= 1024:
        raise ValueError('invalid backup context')
    if os.path.samefile(data_dir, receipt_dir):
        raise ValueError('separate receipt directory required')


def _write(fd, name, data):
    tmp = '.stage-' + secrets.token_hex(16)
    out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=fd)
    try:
        with os.fdopen(out, 'wb') as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data); f.flush(); os.fsync(f.fileno())
        os.link(tmp, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        os.fsync(fd)
    finally:
        os.unlink(tmp, dir_fd=fd)
        os.fsync(fd)


def _tag(key, payload):
    return hmac.digest(key, encode(['qryptpath-backup-intent-v1', payload]).encode(), 'sha256').hex()


def stage(data_dir, receipt_dir, name, raw, state_key, backup_key, receipt_key, context, expected):
    """Write ciphertext first, then authenticate and durably publish its receipt."""
    _scope(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context)
    expected = dict(validate(expected))
    blob = create(raw, state_key, backup_key, context, expected)
    return _stage_blob(data_dir, receipt_dir, name, blob, receipt_key, context, expected)


def _stage_blob(data_dir, receipt_dir, name, blob, receipt_key, context, expected):
    temporary = '.qpbk-' + secrets.token_hex(16) + '.tmp'
    payload = dict(name=name, temporary=temporary, digest=hashlib.sha256(blob).hexdigest(),
                   context=hashlib.sha256(context).hexdigest(), checkpoint=expected)
    envelope = dict(payload=payload, mac=_tag(receipt_key, payload))
    with _directory(data_dir) as dfd, _directory(receipt_dir) as rfd:
        _write(dfd, temporary, blob)
        _write(rfd, name+'.intent', encode(envelope).encode())
    return envelope


def finish(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context, expected):
    """Read an authenticated intent; no receipt creation or plaintext publication."""
    _scope(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, context)
    expected = dict(validate(expected))
    p = _read_receipt(receipt_dir, name, receipt_key, context, expected)
    return recover(data_dir, p['temporary'], name, p['digest'], state_key, backup_key, context, expected)


def _read_receipt(receipt_dir, name, receipt_key, context, expected):
    with _directory(receipt_dir) as rfd:
        fd = os.open(name+'.intent', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=rfd)
        with os.fdopen(fd, 'rb') as f:
            st = os.fstat(f.fileno())
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
                    or stat.S_IMODE(st.st_mode) != 0o600 or st.st_size > MAX_RECEIPT):
                raise PermissionError('invalid receipt file')
            raw = f.read(MAX_RECEIPT+1)
            if len(raw) > MAX_RECEIPT: raise ValueError('receipt too large')
        env = json.loads(raw)
        if type(env) is not dict or set(env) != {'payload','mac'} or encode(env).encode() != raw:
            raise ValueError('invalid receipt')
        p, mac = env['payload'], env['mac']
        if (type(p) is not dict or set(p) != {'name','temporary','digest','context','checkpoint'}
                or type(mac) is not str or not DIGEST.fullmatch(mac)):
            raise ValueError('invalid receipt')
        if not hmac.compare_digest(mac, _tag(receipt_key, p)):
            raise PermissionError('receipt authentication failed')
        if (p['name'] != name or type(p['temporary']) is not str or not TEMP.fullmatch(p['temporary'])
                or type(p['digest']) is not str or not DIGEST.fullmatch(p['digest'])
                or p['context'] != hashlib.sha256(context).hexdigest()
                or dict(validate(p['checkpoint'])) != expected):
            raise PermissionError('receipt scope mismatch')
        return p
