"""Synthetic three-account pipe proof. Run only via disposable hosted runner harness."""
import sys
import time
import ctypes
from pathlib import Path
from qryptpath.msp_windows_pipe import Native,Endpoint,pipe_path,synthetic_client,CLIENT_ACCESS,INVALID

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

def run(role,name,service,client,outsider,private,gate):
    api=Native()
    expected={'service':service,'client':client,'outsider':outsider}[role]
    assert len({service,client,outsider})==3
    assert api.current_sid()==expected,'unexpected account'
    if role=='service':
        assert Path(private).read_bytes()==b'fictional-private-marker'
        with Endpoint(name,client) as endpoint:
            assert endpoint.acl_verified
            print('CROSS_SID_READY',flush=True)
            until=time.monotonic()+60
            while not Path(gate).is_file():
                if time.monotonic()>=until:raise TimeoutError('coordination gate')
                time.sleep(.05)
            endpoint.accept(15)
            assert endpoint.receive_probe(10)==PAYLOAD
            print('CROSS_SID_SERVICE_OK private_read=true exact_payload=true',flush=True)
    elif role=='outsider':
        deny_file(private)
        deny_open(api,name,CLIENT_ACCESS)
        print('CROSS_SID_OUTSIDER_OK private_refused=true pipe_refused=true',flush=True)
    else:
        deny_file(private)
        deny_open(api,name,CLIENT_ACCESS|4)
        deny_open(api,name,CLIENT_ACCESS|0x40000)
        deny_open(api,name,CLIENT_ACCESS|0x80000)
        print('CROSS_SID_CLIENT_RESTRICTIONS_OK private_refused=true create_instance_refused=true write_dacl_refused=true write_owner_refused=true',flush=True)
        synthetic_client(name,PAYLOAD,expected_owner=service)
        print('CROSS_SID_CLIENT_OK private_refused=true extra_access_refused=true server_owner_verified=true',flush=True)

if __name__=='__main__':
    if len(sys.argv)!=8:raise SystemExit(2)
    run(*sys.argv[1:])
