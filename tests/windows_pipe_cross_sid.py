"""Synthetic three-account pipe proof. Run only via disposable hosted runner harness."""
import sys
import time
import ctypes
from ctypes import wintypes as W
from pathlib import Path
from qryptpath.msp_windows_pipe import Native,Endpoint,pipe_path,synthetic_client,CLIENT_ACCESS,INVALID,PIPE_NOWAIT,REJECT_REMOTE,bind

PAYLOAD=b'qp-cross-sid-001'

def deny_open(api,name,mask):
    h=api.open(pipe_path(name),mask,0,None,3,0x00110000,None)
    if h not in (None,INVALID):
        api.close(h)
        raise AssertionError('unexpected pipe access')
    if ctypes.get_last_error()!=5:raise AssertionError('expected explicit access denial')

def deny_file(path):
    try:
        with Path(path).open('rb') as f:f.read(1)
    except PermissionError:return
    raise AssertionError('private test file accessible')

class LabEndpoint(Endpoint):
    # Positive control: a second instance is possible, not capacity-refused.
    _max_instances=2

def create_additional(api,name):
    return api.create(pipe_path(name),3,PIPE_NOWAIT|REJECT_REMOTE,2,65536,65536,0,None)

class Mapping(ctypes.Structure):
    _fields_=[('read',W.DWORD),('write',W.DWORD),('execute',W.DWORD),('all',W.DWORD)]

def check_policy(api,name):
    # Check the actual security descriptor against this process's token.
    # This is an ACL decision, not a claim that CreateFile checks every bit.
    a=ctypes.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
    P=ctypes.c_void_p;D=W.DWORD;H=W.HANDLE;B=W.BOOL
    duplicate=bind(a,'DuplicateToken',[H,ctypes.c_int,ctypes.POINTER(H)],B)
    access=bind(a,'AccessCheck',[P,H,D,ctypes.POINTER(Mapping),P,ctypes.POINTER(D),ctypes.POINTER(D),ctypes.POINTER(B)],B)
    h=api.open(pipe_path(name),CLIENT_ACCESS,0,None,3,0x00110000,None)
    if h in (None,INVALID):raise ctypes.WinError(ctypes.get_last_error())
    token=H();imp=H();sd=P()
    try:
        owner=P();group=P();dacl=P()
        # AccessCheck requires both owner and primary group in the descriptor.
        status=api.get_security(h,6,7,ctypes.byref(owner),ctypes.byref(group),ctypes.byref(dacl),None,ctypes.byref(sd))
        if status:raise ctypes.WinError(status)
        if not owner.value or not group.value or not dacl.value:raise OSError('incomplete security descriptor')
        if not api.token(api.current(),10,ctypes.byref(token)):raise ctypes.WinError(ctypes.get_last_error())
        if not duplicate(token,2,ctypes.byref(imp)):raise ctypes.WinError(ctypes.get_last_error())
        mapping=Mapping(0x120089,0x120116,0x1200a0,0x1f01ff)
        for mask,want in ((CLIENT_ACCESS,True),(4,False),(0x40000,False),(0x80000,False)):
            privileges=ctypes.create_string_buffer(4096);size=D(len(privileges));granted=D();allowed=B()
            if not access(sd,imp,mask,ctypes.byref(mapping),privileges,ctypes.byref(size),ctypes.byref(granted),ctypes.byref(allowed)):
                raise ctypes.WinError(ctypes.get_last_error())
            if bool(allowed.value)!=want:raise AssertionError(f'ACL access check mismatch {mask:#x}')
        print('CROSS_SID_ACCESSCHECK_OK permitted_mask=true create_instance=false write_dacl=false write_owner=false',flush=True)
    finally:
        if sd.value:api.local_free(sd)
        if imp.value:api.close(imp)
        if token.value:api.close(token)
        api.close(h)

def run(role,name,service,client,outsider,private,gate):
    api=Native()
    expected={'service':service,'client':client,'outsider':outsider}[role]
    assert len({service,client,outsider})==3
    assert api.current_sid()==expected,'unexpected account'
    policy_name=name[:-1]+('0' if name[-1]!='0' else '1')
    if role=='service':
        assert Path(private).read_bytes()==b'fictional-private-marker'
        with Endpoint(name,client) as endpoint, LabEndpoint(policy_name,client) as policy:
            assert endpoint.acl_verified and policy.acl_verified
            extra=create_additional(api,policy_name)
            if extra in (None,INVALID):raise ctypes.WinError(ctypes.get_last_error())
            api.close(extra)
            print('CROSS_SID_OWNER_SECOND_INSTANCE_OK',flush=True)
            print('CROSS_SID_READY',flush=True)
            until=time.monotonic()+60
            while not Path(gate).is_file():
                if time.monotonic()>=until:raise TimeoutError('coordination gate')
                time.sleep(.05)
            endpoint.accept(15)
            assert endpoint.receive_probe(10)==PAYLOAD
            endpoint.acknowledge_probe()
            print('CROSS_SID_SERVICE_OK private_read=true exact_payload=true',flush=True)
    elif role=='outsider':
        deny_file(private)
        deny_open(api,name,CLIENT_ACCESS)
        print('CROSS_SID_OUTSIDER_OK private_refused=true pipe_refused=true',flush=True)
    else:
        deny_file(private)
        extra=create_additional(api,policy_name)
        if extra not in (None,INVALID):
            api.close(extra)
            raise AssertionError('client created a server instance')
        if ctypes.get_last_error()!=5:raise AssertionError('server creation refusal inconclusive')
        print('CROSS_SID_CLIENT_CREATE_REFUSED',flush=True)
        check_policy(api,policy_name)
        synthetic_client(name,PAYLOAD,expected_owner=service)
        print('CROSS_SID_CLIENT_OK private_refused=true extra_access_refused=true server_owner_verified=true',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    run(*sys.argv[1:])
