"""Windows current-user DPAPI codec for synthetic recovery keys, no machine fallback."""
import ctypes
from ctypes import wintypes
import sys

PREFIX = b'QPK-DPAPI-1\0'
MAX_BLOB = 16384

class Blob(ctypes.Structure):
    _fields_ = [('cbData', wintypes.DWORD), ('pbData', ctypes.POINTER(ctypes.c_ubyte))]

def _blob(data):
    buf = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    return Blob(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))), buf

def _crypt(data, context, protect):
    if sys.platform != 'win32':
        raise OSError('Windows DPAPI required')
    if type(context) is not bytes or len(context) != 32:
        raise ValueError('32-byte context required')
    api = ctypes.WinDLL('crypt32.dll', use_last_error=True, winmode=0x800)
    kernel = ctypes.WinDLL('kernel32.dll', use_last_error=True, winmode=0x800)
    src, srcbuf = _blob(data)
    entropy, entropybuf = _blob(context)
    dest = Blob()
    fn = api.CryptProtectData if protect else api.CryptUnprotectData
    ptr = ctypes.POINTER(Blob)
    fn.argtypes = [ptr, wintypes.LPCWSTR if protect else ctypes.c_void_p, ptr,
                   ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ptr]
    fn.restype = wintypes.BOOL
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    try:
        # CRYPTPROTECT_UI_FORBIDDEN; never CRYPTPROTECT_LOCAL_MACHINE.
        if not fn(ctypes.byref(src), None, ctypes.byref(entropy), None, None, 1, ctypes.byref(dest)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not dest.pbData or not 0 < dest.cbData <= MAX_BLOB:
            raise ValueError('invalid DPAPI output length')
        return ctypes.string_at(dest.pbData, dest.cbData)
    finally:
        ctypes.memset(srcbuf, 0, len(srcbuf))
        if dest.pbData:
            ctypes.memset(dest.pbData, 0, dest.cbData)
            kernel.LocalFree(dest.pbData)

def seal(key, context):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('invalid recovery key')
    return PREFIX + _crypt(key, context, True)

def unseal(blob, context):
    if type(blob) is not bytes or not blob.startswith(PREFIX) or not len(PREFIX) < len(blob) <= MAX_BLOB + len(PREFIX):
        raise ValueError('DPAPI envelope required; raw keys refused')
    key = _crypt(blob[len(PREFIX):], context, False)
    if len(key) != 32:
        raise ValueError('invalid recovered key length')
    return key
