"""One native NTFS lease protocol with the R12 Windows installer and dashboard."""
from contextlib import contextmanager,ExitStack
import ctypes as C
from ctypes import wintypes as W
import os
import stat

LOCK=".qryptpath-update-r7.lock"
PIN=".qryptpath-update-r12.id"
MARKERS=("transition.pending","transition.json","backup.pending")
REPARSE=0x400
DIRECTORY=0x10

class Info(C.Structure):
    _fields_=[(k,W.DWORD) for k in ("attrs","createLow","createHigh","accessLow","accessHigh","writeLow","writeHigh",
                                   "volume","sizeHigh","sizeLow","links","indexHigh","indexLow")]

@contextmanager
def admitted_application(app):
    if app.name!="app" or not app.is_absolute():
        raise PermissionError("installed app location required")
    for name in (app,*app.parents):
        f=name.lstat()
        if not stat.S_ISDIR(f.st_mode) or f.st_file_attributes & REPARSE:
            raise PermissionError("redirected update directory")
    root=app.parent
    k=C.WinDLL("kernel32",use_last_error=True)
    k.CreateFileW.argtypes=(W.LPCWSTR,W.DWORD,W.DWORD,W.LPVOID,W.DWORD,W.DWORD,W.HANDLE)
    k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=(W.HANDLE,);k.CloseHandle.restype=W.BOOL
    k.GetFileInformationByHandle.argtypes=(W.HANDLE,C.POINTER(Info));k.GetFileInformationByHandle.restype=W.BOOL
    k.GetFinalPathNameByHandleW.argtypes=(W.HANDLE,W.LPWSTR,W.DWORD,W.DWORD);k.GetFinalPathNameByHandleW.restype=W.DWORD
    k.ReadFile.argtypes=(W.HANDLE,W.LPVOID,W.DWORD,C.POINTER(W.DWORD),W.LPVOID);k.ReadFile.restype=W.BOOL
    def checked(p,stack):
        h=k.CreateFileW(str(p),0x80000000,1,None,3,0x00200000,None)
        if h==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
        stack.callback(k.CloseHandle,h)
        m=Info()
        if not k.GetFileInformationByHandle(h,C.byref(m)) or m.links!=1 or m.attrs&(REPARSE|DIRECTORY):
            raise PermissionError("invalid linked admission file")
        buf=C.create_unicode_buffer(32768)
        n=k.GetFinalPathNameByHandleW(h,buf,len(buf),0)
        if not 0<n<len(buf) or buf.value.casefold()!=("\\\\?\\"+str(p)).casefold():
            raise PermissionError("admission handle path mismatch")
        return h,m

    with ExitStack() as handles:
        _,f=checked(root/LOCK,handles)
        if f.sizeHigh or f.sizeLow:raise PermissionError("unexpected lock size")
        bound,g=checked(root/PIN,handles)
        value=C.create_string_buffer(27);count=W.DWORD()
        if (g.sizeHigh or g.sizeLow!=26 or not k.ReadFile(bound,value,len(value),C.byref(count),None)
            or count.value!=26 or value.raw[:26]!=f"{f.volume:08x}:{f.indexHigh:08x}:{f.indexLow:08x}".encode()):
            raise PermissionError("lock identity mismatch")
        for name in MARKERS:
            try:(root/name).lstat()
            except FileNotFoundError:continue
            raise PermissionError("recovery required")
        yield
