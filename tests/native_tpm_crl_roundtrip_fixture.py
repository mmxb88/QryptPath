"""Synthetic fixture; no physical TPM, no production initialization."""
import hashlib
import secrets
import os
import subprocess
import tempfile
from unittest.mock import patch
import sys
from pathlib import Path
from crl_registry import prepare_initial,_scope
from tpm_native_crl_registry import NativeTPMCRLRegistry
from tpm_native_nv import NativeAnchor,NativeNV
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment

def registry(base,role,*,initialize=False):
    if role not in ('authority','external'):
        raise ValueError('invalid role')
    root=base/role/'crl-registry'
    ca=base/'certs'/'ca.pem'
    crl=root/'active.crl'
    identity=hashlib.sha256(('qryptpath-r87:'+role).encode()).hexdigest()

    if initialize:
        index=secrets.token_hex(16).encode()
        owner=secrets.token_hex(16).encode()
        with os.fdopen(os.open(root/'index.auth',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as out:
            out.write(index)
        with tempfile.TemporaryDirectory(prefix='qp-owner-') as tmp:
            p=Path(tmp)/'owner'
            p.write_bytes(owner); p.chmod(0o600)
            result=subprocess.run(['/usr/bin/tpm2_changeauth','-T','swtpm:path='+str(root/'tpm.sock'),
                '-c','o','file:'+str(p)],capture_output=True,timeout=5,
                env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
            if result.returncode:
                raise PermissionError('simulator owner setup refused')
        anchor=NativeAnchor(root/'history.json',identity,NativeNV(root/'tpm.sock',index))
        key=secrets.token_bytes(32)
        with (root/'key').open('xb') as f:
            f.write(key)
        (root/'key').chmod(0o600)
        store=WitnessStore.provision(root/'registry.db',key,prepare_initial(ca,crl))
        anchor.initialize(fresh_commitment(store,identity)[1],owner_secret=owner)
    else:
        with (root/'index.auth').open('rb') as inp:
            index=inp.read(33)
        anchor=NativeAnchor(root/'history.json',identity,NativeNV(root/'tpm.sock',index))
        store=WitnessStore(root/'registry.db',(root/'key').read_bytes(),{_scope(ca)})
    return NativeTPMCRLRegistry(store,ca_file=ca,anchor=anchor)

if __name__=='__main__':
    base=Path(sys.argv[1]); role=sys.argv[2]; mode=sys.argv[3]
    if mode=='init':
        r=registry(base,role,initialize=True)
        assert r.store.read(r.scope)[0]==0
    elif mode=='revoke':
        r=registry(base,role)
        root=base/role/'crl-registry'
        assert r.rotate(root/'active.crl',base/'certs'/'revoked.crl')[0]==1
        (root/'active.crl').write_bytes((base/'certs'/'revoked.crl').read_bytes())
        assert r.store.read(r.scope)[0]==1
    elif mode=='interrupt':
        r=registry(base,role)
        root=base/role/'crl-registry'
        a=r.store.anchor
        previous=a.nv.read()
        saved=(root/'history.json').read_bytes()
        original=r.local.read(r.scope)
        with patch.object(a,'write',side_effect=OSError('synthetic interrupted history commit')):
            try:
                r.rotate(root/'active.crl',base/'certs'/'revoked.crl')
            except OSError:
                pass
            else:
                raise AssertionError('interruption unexpectedly admitted')
        assert a.nv.read()!=previous
        assert (root/'history.json').read_bytes()==saved
        assert r.local.read(r.scope)==original
        try:
            r.store.read(r.scope)
        except PermissionError:
            pass
        else:
            raise AssertionError('divergence unexpectedly admitted')
    else:
        raise ValueError('invalid operation')
