"""Read-only NTFS stream admission. No stream removal or execution.

Windows enumeration fails closed if the filesystem cannot answer. On POSIX
this check is not applicable; it is not a claim about extended attributes.
Trusted exclusive directory access remains a prerequisite.
"""
import ctypes
import sys
from pathlib import Path

def refuse_named_streams(path):
    if sys.platform!='win32':
        return
    from ctypes import wintypes
    class StreamData(ctypes.Structure):
        _fields_=[('size',ctypes.c_longlong),('name',wintypes.WCHAR*296)]
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    first=k.FindFirstStreamW
    first.argtypes=[wintypes.LPCWSTR,ctypes.c_int,ctypes.POINTER(StreamData),wintypes.DWORD]
    first.restype=wintypes.HANDLE
    nxt=k.FindNextStreamW
    nxt.argtypes=[wintypes.HANDLE,ctypes.POINTER(StreamData)]
    nxt.restype=wintypes.BOOL
    close=k.FindClose
    close.argtypes=[wintypes.HANDLE]
    close.restype=wintypes.BOOL
    data=StreamData()
    invalid=ctypes.c_void_p(-1).value
    ctypes.set_last_error(0)
    handle=first(str(Path(path).absolute()),0,ctypes.byref(data),0)
    if handle==invalid:
        if ctypes.get_last_error()==38: # ERROR_HANDLE_EOF, no streams
            return
        raise ValueError('stream enumeration unavailable')
    try:
        while True:
            if data.name!='::$DATA':
                raise ValueError('named data stream refused')
            ctypes.set_last_error(0)
            if not nxt(handle,ctypes.byref(data)):
                if ctypes.get_last_error()!=38:
                    raise ValueError('stream enumeration incomplete')
                break
    finally:
        close(handle)
