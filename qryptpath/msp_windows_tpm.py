"""Read-only Windows CNG platform-provider capability probe; not TPM attestation."""
import ctypes
import sys
from ctypes import wintypes

PROVIDER='Microsoft Platform Crypto Provider'
NCRYPT_IMPL_HARDWARE_FLAG=1
NCRYPT_IMPL_SOFTWARE_FLAG=2
NCRYPT_IMPL_REMOVABLE_FLAG=8
NCRYPT_IMPL_VIRTUAL_ISOLATION_FLAG=32
NCRYPT_SILENT_FLAG=0x40
PROPERTY='Impl Type'


def classify(open_status,property_status=None,flags=None):
    # Native status is not a proof that a physical TPM exists.
    result=dict(schema='qryptpath-windows-tpm-capability-1',provider=PROVIDER,
                status='unavailable',provider_opened=False,implementation_flags=None,
                hardware_reported=False,software_reported=False,virtual_isolation_reported=False,
                physical_tpm_verified=False,key_protection_verified=False,attestation_verified=False,
                keys_created=0,system_modified=False)
    if open_status:
        result['native_status']=f'0x{open_status & 0xffffffff:08x}'
        return result
    result['provider_opened']=True
    result['status']='implementation-unknown'
    if property_status or type(flags) is not int or not 0<=flags<=0xffffffff:
        if property_status:result['native_status']=f'0x{property_status & 0xffffffff:08x}'
        return result
    result.update(implementation_flags=flags,hardware_reported=bool(flags&NCRYPT_IMPL_HARDWARE_FLAG),
                  software_reported=bool(flags&NCRYPT_IMPL_SOFTWARE_FLAG),
                  virtual_isolation_reported=bool(flags&NCRYPT_IMPL_VIRTUAL_ISOLATION_FLAG),
                  removable_reported=bool(flags&NCRYPT_IMPL_REMOVABLE_FLAG))
    if result['hardware_reported'] and not result['software_reported']:
        result['status']='hardware-reported'
    elif result['software_reported'] and not result['hardware_reported']:
        result['status']='software-reported'
    else:result['status']='implementation-ambiguous'
    return result


def probe():
    if sys.platform!='win32':
        result=classify(1)
        result.update(status='unsupported-platform')
        result.pop('native_status',None)
        return result
    # Load the OS provider from System32, not the current application directory.
    lib=ctypes.WinDLL('ncrypt.dll',winmode=0x800)
    handle=ctypes.c_size_t()
    open_provider=lib.NCryptOpenStorageProvider
    open_provider.argtypes=[ctypes.POINTER(ctypes.c_size_t),wintypes.LPCWSTR,wintypes.DWORD]
    open_provider.restype=ctypes.c_long
    get_property=lib.NCryptGetProperty
    get_property.argtypes=[ctypes.c_size_t,wintypes.LPCWSTR,ctypes.c_void_p,wintypes.DWORD,ctypes.POINTER(wintypes.DWORD),wintypes.DWORD]
    get_property.restype=ctypes.c_long
    free=lib.NCryptFreeObject
    free.argtypes=[ctypes.c_size_t]
    free.restype=ctypes.c_long
    status=open_provider(ctypes.byref(handle),PROVIDER,0)
    if status:return classify(status)
    if not handle.value:return classify(0,1)
    try:
        value=wintypes.DWORD()
        received=wintypes.DWORD()
        status=get_property(handle,PROPERTY,ctypes.byref(value),ctypes.sizeof(value),ctypes.byref(received),NCRYPT_SILENT_FLAG)
        if status or received.value!=ctypes.sizeof(value):return classify(0,status or 1)
        return classify(0,0,value.value)
    finally:
        free(handle)


def main(argv=None):
    import argparse,json
    from pathlib import Path
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        result=probe()
        with a.output.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2,sort_keys=True)
    except (OSError,ValueError):return 2
    return 0

if __name__=='__main__':raise SystemExit(main())
