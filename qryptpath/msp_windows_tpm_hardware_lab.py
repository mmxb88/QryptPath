"""Explicit disposable native TPM lab; never use production keys or auto-run in CI."""
import ctypes
import hashlib
import hmac
import json
import secrets
import sys
import tempfile
from pathlib import Path
from .msp_windows_tpm import probe
from .msp_windows_tpm_keys import (PlatformKeyStore,NativeRefusal,bind,checked,
    HANDLE,DWORD,PTR,SILENT,PREFIX,protect_key,load_protected_key,decode,encode)
from ctypes import wintypes

NTE_BAD_KEYSET=0x80090016

def refuse_export(store,name):
    export=bind(store.lib,'NCryptExportKey',
        [HANDLE,HANDLE,wintypes.LPCWSTR,PTR,PTR,DWORD,ctypes.POINTER(DWORD),DWORD])
    statuses={}
    with store.existing(name) as handle:
        for blob in ('RSAPRIVATEBLOB','RSAFULLPRIVATEBLOB'):
            n=DWORD()
            status=export(handle,0,blob,None,None,0,ctypes.byref(n),SILENT)
            # Never request private key bytes. A successful sizing call is
            # inconclusive, so do not qualify it as a refused export.
            statuses[blob]=f'0x{status & 0xffffffff:08x}'
            if status==0:raise NativeRefusal('private export sizing not refused')
            # Only permission/policy denial counts, not unsupported blob format.
            if status & 0xffffffff not in (0x80090010,0x8009000b):
                raise NativeRefusal('private export refusal reason inconclusive')
    return statuses

def cleanup_created(store,name):
    """Only invoked for the random name successfully created by this invocation."""
    key=HANDLE()
    checked(store.open(store.handle,ctypes.byref(key),name,0,SILENT))
    if not key.value:raise NativeRefusal('missing cleanup handle')
    delete=bind(store.lib,'NCryptDeleteKey',[HANDLE,DWORD])
    status=delete(key,SILENT)
    if status:
        store.free(key)
        checked(status)
    # Delete success releases the key handle; do not free it twice.
    again=HANDLE()
    status=store.open(store.handle,ctypes.byref(again),name,0,SILENT)
    if status==0:
        if again.value:store.free(again)
        raise NativeRefusal('deleted key still opens')
    if status & 0xffffffff != NTE_BAD_KEYSET:
        raise NativeRefusal('deletion persistence inconclusive')

def exercise(*,authorized=False):
    if authorized is not True:raise ValueError('explicit disposable key authorization required')
    capability=probe()
    report=dict(schema='qryptpath-native-ksp-lab-1',capability=capability,
        result='blocked',synthetic_only=True,keys_created=0,keys_deleted=0,
        roundtrip=False,reopen=False,tamper_refused=False,export_sizing_refused=False,
        physical_tpm_verified=False,attestation_verified=False,cross_user_verified=False,
        production_keys_accessed=False)
    if capability['status']!='hardware-reported' or capability['virtual_isolation_reported']:
        report['reason']='eligible provider unavailable'
        return report
    name=PREFIX+secrets.token_hex(16)
    report['test_key_name']=name
    created=False
    try:
        with PlatformKeyStore() as store:
            store.provision(name)
            created=True
            report['keys_created']=1
            report['export_statuses']=refuse_export(store,name)
            report['export_sizing_refused']=True
        key=secrets.token_bytes(32)
        with tempfile.TemporaryDirectory(prefix='qryptpath-tpm-lab-') as d:
            p=Path(d)/'synthetic.tpm'
            protect_key(key,name,p,authorized=True)
            report['roundtrip']=True
            restored=load_protected_key(p)
            if not hmac.compare_digest(key,restored):raise NativeRefusal('reopen mismatch')
            report['reopen']=True
            n,ct=decode(p.read_bytes())
            tampered=ct[:-1]+bytes([ct[-1]^1])
            bad=Path(d)/'tampered.tpm'
            bad.write_bytes(encode(n,tampered))
            try:load_protected_key(bad)
            except NativeRefusal:report['tamper_refused']=True
            else:raise NativeRefusal('tampered ciphertext accepted')
        report['result']='candidate-pass'
    except (OSError,ValueError) as exc:
        report['result']='failed'
        report['reason']=str(exc)
        if not created:report['possible_partial_provision']=True
    finally:
        if created:
            try:
                with PlatformKeyStore() as store:cleanup_created(store,name)
                report['keys_deleted']=1
            except (OSError,ValueError) as exc:
                report['result']='failed'
                report['cleanup_error']=str(exc)
    return report

def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--authorize-disposable-key',action='store_true')
    p.add_argument('--output',type=Path,required=True)
    a=p.parse_args(argv)
    if not a.authorize_disposable_key:return 2
    try:
        # Reserve report before any native key operation.
        with a.output.open('x',encoding='utf-8') as f:
            report=exercise(authorized=True)
            json.dump(report,f,indent=2,sort_keys=True)
    except (OSError,ValueError):return 2
    return 0 if report['result']=='candidate-pass' else 3

if __name__=='__main__':raise SystemExit(main())
