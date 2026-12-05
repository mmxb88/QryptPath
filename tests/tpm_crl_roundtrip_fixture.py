"""Synthetic fixture; no physical TPM, no production initialization."""
import hashlib
import secrets
import sys
from pathlib import Path
from crl_registry import prepare_initial,_scope
from tpm_crl_registry import TPMCRLRegistry
from tpm_sim_anchor import SimAnchor,SimNV
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment

def registry(base,role,*,initialize=False):
    if role not in ('authority','external'):
        raise ValueError('invalid role')
    root=base/role/'crl-registry'
    ca=base/'certs'/'ca.pem'
    crl=root/'active.crl'
    identity=hashlib.sha256(('qryptpath-r76:'+role).encode()).hexdigest()
    anchor=SimAnchor(root/'history.json',identity,SimNV(root/'tpm.sock'))
    if initialize:
        key=secrets.token_bytes(32)
        with (root/'key').open('xb') as f:
            f.write(key)
        (root/'key').chmod(0o600)
        store=WitnessStore.provision(root/'registry.db',key,prepare_initial(ca,crl))
        anchor.initialize(fresh_commitment(store,identity)[1])
    else:
        store=WitnessStore(root/'registry.db',(root/'key').read_bytes(),{_scope(ca)})
    return TPMCRLRegistry(store,ca_file=ca,anchor=anchor)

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
    else:
        raise ValueError('invalid operation')
