"""Disposable hosted lab: assign/remove only SeServiceLogonRight for exact local SID."""
import ctypes,os,sys
from ctypes import wintypes as W
from qryptpath.msp_windows_pipe import bind,sid

P=ctypes.c_void_p
D=W.DWORD
L=ctypes.c_long
class Attributes(ctypes.Structure):
    _fields_=[('Length',D),('RootDirectory',P),('ObjectName',P),('Attributes',D),
              ('SecurityDescriptor',P),('SecurityQualityOfService',P)]
class Unicode(ctypes.Structure):
    _fields_=[('Length',W.USHORT),('MaximumLength',W.USHORT),('Buffer',W.LPWSTR)]

def change(action,account):
    if sys.platform!='win32' or os.environ.get('GITHUB_ACTIONS')!='true' or os.environ.get('RUNNER_ENVIRONMENT')!='github-hosted':
        raise ValueError('disposable hosted Windows lab only')
    account=sid(account)
    if action not in ('grant','revoke'):raise ValueError('invalid action')
    a=ctypes.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
    k=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
    convert=bind(a,'ConvertStringSidToSidW',[W.LPCWSTR,ctypes.POINTER(P)],W.BOOL)
    free=bind(k,'LocalFree',[P],P)
    open_policy=bind(a,'LsaOpenPolicy',[P,ctypes.POINTER(Attributes),D,ctypes.POINTER(P)],L)
    close=bind(a,'LsaClose',[P],L)
    add=bind(a,'LsaAddAccountRights',[P,P,ctypes.POINTER(Unicode),D],L)
    remove=bind(a,'LsaRemoveAccountRights',[P,P,W.BOOL,ctypes.POINTER(Unicode),D],L)
    winerror=bind(a,'LsaNtStatusToWinError',[L],D)
    def check(status):
        if status:raise ctypes.WinError(winerror(status))
    ptr=P();policy=P()
    if not convert(account,ctypes.byref(ptr)):raise ctypes.WinError(ctypes.get_last_error())
    try:
        attrs=Attributes();attrs.Length=ctypes.sizeof(attrs)
        check(open_policy(None,ctypes.byref(attrs),0x810,ctypes.byref(policy)))
        text='SeServiceLogonRight'
        right=Unicode(len(text)*2,(len(text)+1)*2,text)
        if action=='grant':check(add(policy,ptr,ctypes.byref(right),1))
        else:check(remove(policy,ptr,False,ctypes.byref(right),1))
        print('LAB_SERVICE_LOGON_RIGHT_'+action.upper()+'_OK')
    finally:
        if policy.value:close(policy)
        free(ptr)
if __name__=='__main__':
    if len(sys.argv)!=3:raise SystemExit(2)
    change(*sys.argv[1:])
