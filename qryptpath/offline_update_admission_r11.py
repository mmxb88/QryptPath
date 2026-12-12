"""R7 launcher guard for the exact R11 installation family."""
from contextlib import contextmanager
import ctypes as C
from ctypes import wintypes as W
import os
import stat

ROOTS=frozenset(("QryptPath-Installer-R7-Lab","QryptPath-Dashboard-R11"))
MARKERS=("transition.pending","transition.json","backup.pending")

@contextmanager
def admitted_application(app):
    root=app.parent
    if root.name not in ROOTS:
        yield  # Existing product family does not share the R11 update protocol.
        return
    if app.name!="app" or root.resolve(strict=True)!=root or root.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError("invalid installation root")
    gate=root/".qryptpath-update-r7.lock"
    s=gate.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or s.st_size or s.st_nlink!=1:
        raise PermissionError("invalid update lease path")
    k=C.WinDLL("kernel32",use_last_error=True)
    k.CreateFileW.argtypes=(W.LPCWSTR,W.DWORD,W.DWORD,W.LPVOID,W.DWORD,W.DWORD,W.HANDLE)
    k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=(W.HANDLE,);k.CloseHandle.restype=W.BOOL
    handle=k.CreateFileW(str(gate),0x80000000,1,None,3,0x00200000,None)
    if handle==C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    try:
        for name in MARKERS:
            try:(root/name).lstat()
            except FileNotFoundError:continue
            raise PermissionError("recovery required")
        yield
    finally:k.CloseHandle(handle)
