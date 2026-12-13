"""Windows lab-only SQLCipher storage boundary. No privileged/same-user isolation."""
import ctypes as c
from ctypes import wintypes as w
from contextlib import ExitStack
import os
from pathlib import Path
import re

from .core import identifier
from .quality_cipher_index_04 import (
    EncryptedQualityIndex, FORMAT, VERSION, _cipher_header, _connect, _raw_key,
    unwrap_dpapi,
)
from .quality_index_03 import SCHEMA

P = c.c_void_p
UP = c.POINTER
D, H, B, S = w.DWORD, w.HANDLE, w.BOOL, w.LPCWSTR
INVALID = c.c_void_p(-1).value
# Share read/write, deliberately not delete; retained path handles prevent rename.
SHARE = 3
OPEN_EXISTING = 3
OPEN_REPARSE = 0x00200000
BACKUP_SEMANTICS = 0x02000000
DIR = 0x10
REPARSE = 0x400
READ_CONTROL = 0x20000
FILE_READ_ATTRIBUTES = 0x80
FILE_ALL_ACCESS = 0x1F01FF


class SA(c.Structure):
    _fields_ = [('length', D), ('descriptor', P), ('inherit', B)]


class FileInfo(c.Structure):
    _fields_ = [('attrs', D), ('created', w.FILETIME), ('accessed', w.FILETIME),
                ('written', w.FILETIME), ('volume', D), ('size_hi', D), ('size_lo', D),
                ('links', D), ('index_hi', D), ('index_lo', D)]


class ACLInfo(c.Structure):
    _fields_ = [('count', D), ('used', D), ('free', D)]


def _api(dll, name, ret, *args):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = ret, args
    return fn


class _Native:
    def __init__(self):
        if os.name != 'nt':
            raise OSError('native Windows NTFS required')
        k = c.WinDLL('kernel32', use_last_error=True)
        a = c.WinDLL('advapi32', use_last_error=True)
        self.current_process = _api(k, 'GetCurrentProcess', H)
        self.close = _api(k, 'CloseHandle', B, H)
        self.local_free = _api(k, 'LocalFree', P, P)
        self.open_token = _api(a, 'OpenProcessToken', B, H, D, UP(H))
        self.token_info = _api(a, 'GetTokenInformation', B, H, D, P, D, UP(D))
        self.sid_string = _api(a, 'ConvertSidToStringSidW', B, P, UP(P))
        self.make_sd = _api(a, 'ConvertStringSecurityDescriptorToSecurityDescriptorW',
                            B, S, D, UP(P), P)
        self.create_dir = _api(k, 'CreateDirectoryW', B, S, UP(SA))
        self.open = _api(k, 'CreateFileW', H, S, D, D, P, D, D, H)
        self.info = _api(k, 'GetFileInformationByHandle', B, H, UP(FileInfo))
        self.sec = _api(a, 'GetSecurityInfo', D, H, D, D, UP(P), P, UP(P), P, UP(P))
        self.ctl = _api(a, 'GetSecurityDescriptorControl', B, P, UP(w.WORD), UP(D))
        self.acl_info = _api(a, 'GetAclInformation', B, P, P, D, D)
        self.get_ace = _api(a, 'GetAce', B, P, D, UP(P))
        self.volume_path = _api(k, 'GetVolumePathNameW', B, S, w.LPWSTR, D)
        self.drive_type = _api(k, 'GetDriveTypeW', w.UINT, S)
        self.fs_info = _api(k, 'GetVolumeInformationW', B, S, w.LPWSTR, D, UP(D),
                            UP(D), UP(D), w.LPWSTR, D)
        self.module = _api(k, 'GetModuleHandleW', H, S)
        self.module_name = _api(k, 'GetModuleFileNameW', D, H, w.LPWSTR, D)
        tok = H()
        self.ok(self.open_token(self.current_process(), 8, c.byref(tok)))
        try:
            self.user = self.token_sid(tok, 1)
            self.owner = self.token_sid(tok, 4)
        finally:
            self.close(tok)

    def token_buffer(self, tok, info_class):
        # TOKEN_USER and TOKEN_OWNER each start with a pointer into this buffer.
        size = D()
        self.token_info(tok, info_class, None, 0, c.byref(size))
        if not size.value:
            raise c.WinError(c.get_last_error())
        buf = c.create_string_buffer(size.value)
        self.ok(self.token_info(tok, info_class, buf, size, c.byref(size)))
        return buf

    def token_sid(self, tok, info_class):
        buf = self.token_buffer(tok, info_class)
        return self.sid(c.cast(buf, UP(P)).contents)

    @staticmethod
    def ok(result):
        if not result:
            raise c.WinError(c.get_last_error())
        return result

    def sid(self, sid):
        result = P()
        self.ok(self.sid_string(sid, c.byref(result)))
        try:
            return c.wstring_at(result)
        finally:
            self.local_free(result)

    def file(self, path, *, directory, security=True, create=False):
        h = self.open(str(path), FILE_READ_ATTRIBUTES | (READ_CONTROL if security else 0)
                      | (0x40000000 if create else 0), SHARE, None,
                      1 if create else OPEN_EXISTING,
                      OPEN_REPARSE | (BACKUP_SEMANTICS if directory else 0), None)
        if h == INVALID or h is None:
            raise c.WinError(c.get_last_error())
        try:
            info = FileInfo()
            self.ok(self.info(h, c.byref(info)))
            if info.attrs & REPARSE or bool(info.attrs & DIR) != directory:
                raise PermissionError('ordinary non-reparse file or directory required')
            if not directory and info.links != 1:
                raise PermissionError('one NTFS file link required')
            if security:
                self.check_acl(h, directory)
        except BaseException:
            self.close(h)
            raise
        return h

    def check_acl(self, h, directory):
        owner, dacl, sd = P(), P(), P()
        err = self.sec(h, 1, 5, c.byref(owner), None, c.byref(dacl), None, c.byref(sd))
        if err:
            raise c.WinError(err)
        try:
            control, revision = w.WORD(), D()
            self.ok(self.ctl(sd, c.byref(control), c.byref(revision)))
            if not owner or self.sid(owner) != self.user or not dacl:
                raise PermissionError('token user ownership and non-null DACL required')
            if directory and not control.value & 0x1000:
                raise PermissionError('private root DACL must be protected from inheritance')
            acl = ACLInfo()
            self.ok(self.acl_info(dacl, c.byref(acl), c.sizeof(acl), 2))
            if acl.count != 1:
                raise PermissionError('require exactly one owner-only access ACE')
            ace = P()
            self.ok(self.get_ace(dacl, 0, c.byref(ace)))
            kind, flags = c.string_at(ace, 2)
            if (kind != 0 or flags not in ((3,) if directory else (0, 0x10))
                    or D.from_address(ace.value + 4).value != FILE_ALL_ACCESS
                    or self.sid(P(ace.value + 8)) != self.user):
                raise PermissionError('unexpected access ACE, inheritance or SID')
        finally:
            self.local_free(sd)

    def ntfs(self, path):
        volume = c.create_unicode_buffer(32768)
        fs = c.create_unicode_buffer(32)
        self.ok(self.volume_path(str(path), volume, len(volume)))
        if self.drive_type(volume.value) != 3:
            raise PermissionError('fixed local volume required')
        self.ok(self.fs_info(volume.value, None, 0, None, None, None, fs, len(fs)))
        if fs.value != 'NTFS':
            raise PermissionError('NTFS required')


def _local(path):
    raw = os.fspath(path)
    if (type(raw) is not str or not re.fullmatch(r'[A-Za-z]:[\\/].*', raw)
            or '\x00' in raw):
        raise ValueError('absolute local DOS path required')
    p = Path(raw)
    parts = raw[3:].replace('/', '\\').split('\\')
    if any(not s or s.endswith((' ', '.')) or any(ch in s for ch in ':<>|"*?')
           or any(ord(ch) < 32 for ch in s) or
           re.match(r'(?i)^(con|aux|nul|prn|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\.|$)', s)
           for s in parts):
        raise ValueError('ambiguous or reserved path component')
    return p


def _pin(native, stack, path, *, include_root):
    # Prevent ordinary directory swaps by pinning every non-volume ancestor.
    for folder in (*reversed(path.parents), path):
        if folder == Path(folder.anchor) or (folder == path and not include_root):
            continue
        stack.callback(native.close, native.file(folder, directory=True, security=(folder == path)))


def create_windows_private_root(path, *, authorized=False):
    if authorized is not True:
        raise PermissionError('explicit lab consent required')
    path = _local(path)
    n = _Native()
    with ExitStack() as s:
        _pin(n, s, path, include_root=False)
        n.ntfs(path.parent)
        descriptor = P()
        n.ok(n.make_sd(f'O:{n.user}D:P(A;OICI;FA;;;{n.user})', 1, c.byref(descriptor), None))
        try:
            sa = SA(c.sizeof(SA), descriptor, False)
            if not n.create_dir(str(path), c.byref(sa)):
                err = c.get_last_error()
                if err in (80, 183):
                    raise FileExistsError(str(path))
                raise c.WinError(err)
        finally:
            n.local_free(descriptor)
        n.close(n.file(path, directory=True))
    return path


def loaded_sqlcipher_extension():
    """Report the loaded extension path and byte digest, not publisher attestation."""
    import sqlcipher3._sqlite3 as extension
    n = _Native()
    expected = Path(extension.__file__)
    h = n.ok(n.module(str(expected)))
    actual = c.create_unicode_buffer(32768)
    size = n.module_name(h, actual, len(actual))
    if not size or size >= len(actual) or not os.path.samefile(actual.value, expected):
        raise RuntimeError('loaded SQLCipher path not verified')
    with open(actual.value, 'rb') as stream:
        from hashlib import file_digest
        return {'name': expected.name, 'sha256': file_digest(stream, 'sha256').hexdigest()}


class WindowsEncryptedQualityIndex(EncryptedQualityIndex):
    """Explicit lab adapter. Organization authentication stays outside this class."""
    def __init__(self, path, tenant, *, wrapped_key, create=False, authorized=False):
        if authorized is not True:
            raise PermissionError('explicit lab consent required')
        self.tenant = identifier(tenant)
        self.path = _local(path)
        if not re.fullmatch(r'[A-Za-z0-9_-]{1,64}\.qpi', self.path.name):
            raise ValueError('bounded index basename required')
        self.db = None
        self._pins = ExitStack()
        self._n = _Native()
        # SQLite creates WAL/SHM itself. Even inside the private DACL, never
        # admit a process whose default owner could make a different SID owner.
        if self._n.owner != self._n.user:
            raise PermissionError('Windows process default token owner must be its user')
        key = unwrap_dpapi(wrapped_key, self.tenant, authorized=True)
        try:
            _raw_key(key)
            _pin(self._n, self._pins, self.path.parent, include_root=True)
            self._n.ntfs(self.path.parent)
            self._sidecars(allow_missing=True, require_absent=create)
            if create:
                self._n.close(self._n.file(self.path, directory=False, create=True))
            self._pins.callback(self._n.close, self._n.file(self.path, directory=False))
            if not create:
                _cipher_header(self.path)
            db, self.cipher_version = _connect(self.path, key)
            self.db = db
            self.module_provenance = loaded_sqlcipher_extension()
            if create:
                db.executescript('BEGIN IMMEDIATE;' + SCHEMA)
                db.executemany('INSERT INTO meta VALUES (?,?)',
                               [('tenant', self.tenant), ('format', FORMAT)])
                db.execute('PRAGMA user_version=1')
                db.commit()
                _cipher_header(self.path)
            if dict(db.execute('SELECT name,value FROM meta')) != {'tenant': self.tenant, 'format': FORMAT}:
                raise ValueError('encrypted index tenant or format mismatch')
            if db.execute('PRAGMA user_version').fetchone()[0] not in (1, VERSION):
                raise ValueError('unsupported encrypted schema version')
            if db.execute('PRAGMA journal_mode=WAL').fetchone() != ('wal',):
                raise RuntimeError('encrypted WAL unavailable')
            db.execute('PRAGMA synchronous=FULL')
            if create:
                self._migrate(db)
            self._sidecars(allow_missing=True)
        except BaseException:
            self.close()
            raise
        finally:
            del key

    def _sidecars(self, *, allow_missing, require_absent=False):
        for suffix in ('-wal', '-shm', '-journal'):
            p = Path(str(self.path) + suffix)
            try:
                handle = self._n.file(p, directory=False)
            except FileNotFoundError:
                if not allow_missing:
                    raise
            else:
                self._n.close(handle)
                if require_absent:
                    raise FileExistsError('refusing pre-existing SQLite sidecar')

    def attest_storage(self):
        if self.db is None:
            raise RuntimeError('index closed')
        with ExitStack() as s:
            _pin(self._n, s, self.path.parent, include_root=True)
            s.callback(self._n.close, self._n.file(self.path, directory=False))
            self._sidecars(allow_missing=True)
        return True

    def close(self):
        try:
            super().close()
        finally:
            self._pins.close()

    def backup(self, *args, **kwargs):
        raise PermissionError('Windows encrypted backup qualification is separate')
