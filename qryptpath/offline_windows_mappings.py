"""Read-only module-name observation of one explicitly authorized same-user Windows process.

Uses Tool Help module snapshots, not ReadProcessMemory, debug privileges,
injection, token impersonation or process modification.
"""
import os
import re
import sys
from .core import identifier

SCHEMA="qryptpath-windows-process-crypto-mappings-1"
LIBRARY=re.compile(r"(?:bcrypt|bcryptprimitives|ncrypt|crypt32|cryptbase|cryptsp|schannel|secur32|lib(?:ssl|crypto|gnutls|gcrypt|sodium|nettle|hogweed|oqs|mbedtls|mbedcrypto|mbedx509|wolfssl)(?:[-_.][a-z0-9_-]+)*|mbed(?:tls|crypto|x509)(?:[-_.][a-z0-9_-]+)*|libsodium|ssleay32|libeay32|nss3|softokn3|freebl3|freeblpriv3|smime3|ssl3|sunec|libsunec|libbotan(?:[-_.][a-z0-9_-]+)*|botan(?:[-_.][a-z0-9_-]+)*)\.dll",re.ASCII)
MAX_ROWS=256
MAX_MODULES=4096

def normalize_names(names):
    result=set()
    for name in names:
        if type(name) is not str:raise ValueError("invalid module name")
        name=name.lower()
        if len(name)<=128 and LIBRARY.fullmatch(name):
            result.add(name)
            if len(result)>MAX_ROWS:raise ValueError("module limit")
    return [dict(library=name,deleted=None) for name in sorted(result)]

def collect_windows(pid,alias,*,authorized=False,expected_executable=None):
    if authorized is not True:raise PermissionError("explicit process authorization required")
    identifier(alias)
    if sys.platform!="win32" or type(pid) is not int or not 1<=pid<=2147483647:
        raise ValueError("Windows PID required")
    import ctypes as c
    from ctypes import wintypes as w
    kernel=c.WinDLL("kernel32",use_last_error=True)
    advapi=c.WinDLL("advapi32",use_last_error=True)
    def bind(lib,name,result,*args):
        f=getattr(lib,name);f.restype=result;f.argtypes=args
        return f
    open_process=bind(kernel,"OpenProcess",w.HANDLE,w.DWORD,w.BOOL,w.DWORD)
    current=bind(kernel,"GetCurrentProcess",w.HANDLE)
    close=bind(kernel,"CloseHandle",w.BOOL,w.HANDLE)
    wait=bind(kernel,"WaitForSingleObject",w.DWORD,w.HANDLE,w.DWORD)
    image=bind(kernel,"QueryFullProcessImageNameW",w.BOOL,w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD))
    token=bind(advapi,"OpenProcessToken",w.BOOL,w.HANDLE,w.DWORD,c.POINTER(w.HANDLE))
    info=bind(advapi,"GetTokenInformation",w.BOOL,w.HANDLE,c.c_int,c.c_void_p,w.DWORD,c.POINTER(w.DWORD))
    equal=bind(advapi,"EqualSid",w.BOOL,c.c_void_p,c.c_void_p)
    snap=bind(kernel,"CreateToolhelp32Snapshot",w.HANDLE,w.DWORD,w.DWORD)
    class Entry(c.Structure):
        _fields_=[("dwSize",w.DWORD),("th32ModuleID",w.DWORD),("th32ProcessID",w.DWORD),
                  ("GlblcntUsage",w.DWORD),("ProccntUsage",w.DWORD),("modBaseAddr",c.c_void_p),
                  ("modBaseSize",w.DWORD),("hModule",w.HMODULE),
                  ("szModule",w.WCHAR*256),("szExePath",w.WCHAR*260)]
    first=bind(kernel,"Module32FirstW",w.BOOL,w.HANDLE,c.POINTER(Entry))
    next_=bind(kernel,"Module32NextW",w.BOOL,w.HANDLE,c.POINTER(Entry))
    invalid=c.c_void_p(-1).value

    def user_buffer(process):
        h=w.HANDLE()
        if not token(process,0x0008,c.byref(h)):raise c.WinError(c.get_last_error())
        try:
            needed=w.DWORD()
            if info(h,1,None,0,c.byref(needed)) or c.get_last_error()!=122 or not 1<=needed.value<=65536:
                raise ValueError("token user unavailable")
            buf=c.create_string_buffer(needed.value)
            if not info(h,1,buf,len(buf),c.byref(needed)):raise c.WinError(c.get_last_error())
            return buf
        finally:close(h)

    def same_user(process):
        a=user_buffer(current());b=user_buffer(process)
        if not equal(c.cast(a,c.POINTER(c.c_void_p))[0],c.cast(b,c.POINTER(c.c_void_p))[0]):
            raise PermissionError("same-user process required")

    def verify_image(process):
        if expected_executable is None:return
        buf=c.create_unicode_buffer(32768)
        count=w.DWORD(len(buf))
        if not image(process,0,buf,c.byref(count)):raise c.WinError(c.get_last_error())
        if os.path.normcase(os.path.normpath(buf.value))!=os.path.normcase(expected_executable):
            raise ValueError("process executable differs from authorized scope")

    def modules():
        # Both native and WOW64 module snapshots on a 64-bit collector.
        # No retry or fallback across denied or unstable targets.
        h=snap(0x00000008|0x00000010,pid)
        if h in (None,invalid):raise c.WinError(c.get_last_error())
        try:
            e=Entry();e.dwSize=c.sizeof(Entry)
            if not first(h,c.byref(e)):raise c.WinError(c.get_last_error())
            names=[]
            while True:
                if e.th32ProcessID!=pid or len(names)>=MAX_MODULES:raise ValueError("module scope or size mismatch")
                # Keep only basenames; no base addresses or paths are exported.
                names.append(e.szModule)
                e.dwSize=c.sizeof(Entry)
                if not next_(h,c.byref(e)):
                    if c.get_last_error()!=18:raise c.WinError(c.get_last_error())
                    break
            return sorted(names,key=lambda n:n.lower())
        finally:close(h)

    # QUERY_LIMITED_INFORMATION and SYNCHRONIZE only; no VM_READ right.
    process=open_process(0x1000|0x100000,False,pid)
    if not process:raise c.WinError(c.get_last_error())
    try:
        if wait(process,0)!=258:raise ValueError("process is not running")
        same_user(process);verify_image(process)
        before=modules();after=modules()
        same_user(process);verify_image(process)
        if wait(process,0)!=258 or before!=after:raise ValueError("process modules changed; retry manually")
        rows=normalize_names(before)
    finally:close(process)
    return dict(schema=SCHEMA,application=alias,total=len(rows),rows=rows)

class ApplicationUnavailable(ValueError):
    """Stable absence of an authorized executable from the process snapshot."""


def collect_windows_application(executable,alias,*,authorized=False):
    """Resolve an explicitly selected local executable to one live process.

    Bounded process-name enumeration; inspect only exact basename candidates.
    Refuse absent, inaccessible or ambiguous candidates, never guess a PID.
    The existing collector independently checks owner, image and module stability.
    No process start, memory read, elevation or executable modification.
    """
    if authorized is not True:raise PermissionError("explicit application authorization required")
    identifier(alias)
    if sys.platform!="win32":raise OSError("Windows required")
    from pathlib import Path,PureWindowsPath
    import stat,ctypes as c
    from ctypes import wintypes as w
    if type(executable) is not str:raise ValueError("explicit executable path required")
    p=PureWindowsPath(executable)
    if (not p.is_absolute() or not re.fullmatch("[A-Za-z]:",p.drive) or ".." in p.parts
            or p.suffix.lower()!=".exe" or any(ord(x)<32 or x in '"%<>|?*' for x in executable)):
        raise ValueError("absolute local executable required")
    file=Path(executable)
    before=file.lstat()
    if not stat.S_ISREG(before.st_mode) or getattr(before,"st_file_attributes",0)&0x400:
        raise ValueError("ordinary executable required")
    target=str(file.resolve(strict=True))
    kernel=c.WinDLL("kernel32",use_last_error=True)
    def bind(name,result,*args):
        f=getattr(kernel,name);f.restype=result;f.argtypes=args
        return f
    snap=bind("CreateToolhelp32Snapshot",w.HANDLE,w.DWORD,w.DWORD)
    close=bind("CloseHandle",w.BOOL,w.HANDLE)
    open_process=bind("OpenProcess",w.HANDLE,w.DWORD,w.BOOL,w.DWORD)
    wait=bind("WaitForSingleObject",w.DWORD,w.HANDLE,w.DWORD)
    image=bind("QueryFullProcessImageNameW",w.BOOL,w.HANDLE,w.DWORD,w.LPWSTR,c.POINTER(w.DWORD))
    class Entry(c.Structure):
        _fields_=[("dwSize",w.DWORD),("cntUsage",w.DWORD),("th32ProcessID",w.DWORD),
                  ("th32DefaultHeapID",c.c_size_t),("th32ModuleID",w.DWORD),("cntThreads",w.DWORD),
                  ("th32ParentProcessID",w.DWORD),("pcPriClassBase",w.LONG),("dwFlags",w.DWORD),
                  ("szExeFile",w.WCHAR*260)]
    first=bind("Process32FirstW",w.BOOL,w.HANDLE,c.POINTER(Entry))
    next_=bind("Process32NextW",w.BOOL,w.HANDLE,c.POINTER(Entry))
    def candidates():
        h=snap(2,0)
        if h in (None,c.c_void_p(-1).value):raise c.WinError(c.get_last_error())
        try:
            e=Entry();e.dwSize=c.sizeof(e)
            if not first(h,c.byref(e)):raise c.WinError(c.get_last_error())
            found=[];count=0
            while True:
                count+=1
                if count>4096:raise ValueError("process enumeration limit")
                if e.szExeFile.casefold()==Path(target).name.casefold():
                    found.append(int(e.th32ProcessID))
                    if len(found)>32:raise ValueError("application candidate limit")
                e.dwSize=c.sizeof(e)
                if not next_(h,c.byref(e)):
                    if c.get_last_error()!=18:raise c.WinError(c.get_last_error())
                    break
            return sorted(found)
        finally:close(h)
    selected=candidates()
    handles=[]
    try:
        matched=[]
        for pid in selected:
            h=open_process(0x1000|0x100000,False,pid)
            if not h:raise c.WinError(c.get_last_error())
            handles.append(h)
            if wait(h,0)!=258:raise ValueError("application candidate exited")
            buf=c.create_unicode_buffer(32768);length=w.DWORD(len(buf))
            if not image(h,0,buf,c.byref(length)):raise c.WinError(c.get_last_error())
            if os.path.normcase(os.path.normpath(buf.value))==os.path.normcase(target):
                matched.append((pid,h))
        if not matched:
            if candidates()!=selected or any(wait(h,0)!=258 for h in handles):
                raise ValueError("application candidates changed")
            after=file.lstat()
            if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
                raise ValueError("executable changed during observation")
            raise ApplicationUnavailable("authorized executable not running")
        if len(matched)!=1:raise ValueError("one unambiguous running authorized application required")
        pid,h=matched[0]
        result=collect_windows(pid,alias,authorized=True,expected_executable=target)
        if wait(h,0)!=258 or candidates()!=selected:raise ValueError("application candidates changed")
        after=file.lstat()
        if (before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns)!=(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns):
            raise ValueError("executable changed during observation")
        return result
    finally:
        for h in handles:close(h)
