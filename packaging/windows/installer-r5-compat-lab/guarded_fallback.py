"""Protect detached Windows recovery snapshots against accidental old writers.

Use only for a detached, operator-owned copy. Share-mode protection is effective
while the guard process lives; it is not a same-user privilege boundary.
"""
import ctypes as C
from ctypes import wintypes as W
from contextlib import contextmanager, ExitStack
from pathlib import Path
import os
import stat

FILES = ("inventory-r3.sqlite3", "secure-key.dpapi")

def _private_shape(path, *, directory):
    p=Path(path)
    s=p.lstat()
    check=stat.S_ISDIR if directory else stat.S_ISREG
    if p.resolve(strict=True)!=p or not check(s.st_mode) or s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("unexpected fallback path")
    if not directory and s.st_nlink!=1:
        raise ValueError("fallback file has an unexpected link count")
    return p

def _reject_sidecars(folder):
    for name in ("-journal","-wal","-shm"):
        if os.path.lexists(folder/(FILES[0]+name)):
            raise ValueError("fallback snapshot has an uncommitted SQLite sidecar")

@contextmanager
def guarded_snapshot(root, detached, primary):
    """Deny concurrent file write/delete access; yield only for the detached tree."""
    if os.name!="nt":
        raise OSError("Windows share-mode guard required")
    root=_private_shape(root,directory=True)
    detached=_private_shape(detached,directory=True)
    primary=_private_shape(primary,directory=True)
    if (root not in primary.parents or root not in detached.parents or
        detached==primary or detached in primary.parents or primary in detached.parents):
        raise ValueError("fallback and primary must have separate roots")
    _reject_sidecars(detached)
    k=C.WinDLL("kernel32",use_last_error=True)
    k.CreateFileW.argtypes=(W.LPCWSTR,W.DWORD,W.DWORD,W.LPVOID,W.DWORD,W.DWORD,W.HANDLE)
    k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=(W.HANDLE,); k.CloseHandle.restype=W.BOOL
    invalid=C.c_void_p(-1).value
    with ExitStack() as stack:
        for name in FILES:
            file=_private_shape(detached/name,directory=False)
            if file.samefile(_private_shape(primary/name,directory=False)):
                raise ValueError("fallback file aliases primary state")
            # FILE_SHARE_READ only. Open the object itself, not any reparse target.
            h=k.CreateFileW(str(file),0x80000000,1,None,3,0x00200000,None)
            if h==invalid:
                raise C.WinError(C.get_last_error())
            stack.callback(k.CloseHandle,h)
        _reject_sidecars(detached)
        yield
