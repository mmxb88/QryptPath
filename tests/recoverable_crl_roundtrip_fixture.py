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
from tpm_recoverable_witness import RecoverableWitness
from tpm_recoverable_crl import RecoverableCRL
from tpm_recoverable_nv import RecoverableAnchor
from tpm_native_nv import NativeNV
from qryptpath.msp_witness_authority_ipc import WitnessStore
from qryptpath.msp_authority_state_anchor import fresh_commitment,_commitment

def registry(base,role,*,initialize=False):
    if role not in ('authority','external'):
        raise ValueError('invalid role')
    root=base/role/'crl-registry'
    ca=base/'certs'/'ca.pem'
    crl=root/'active.crl'
    identity=hashlib.sha256(('qryptpath-r94e:'+role).encode()).hexdigest()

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
        for name in ('nv-journal.key','witness-journal.key'):
            with os.fdopen(os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),'wb') as out:
                out.write(secrets.token_bytes(32))
        (root/'lists').mkdir(mode=0o700)
        anchor=RecoverableAnchor(root/'history.json',identity,NativeNV(root/'tpm.sock',index),journal_key=(root/'nv-journal.key').read_bytes())
        key=secrets.token_bytes(32)
        with (root/'key').open('xb') as f:
            f.write(key)
        (root/'key').chmod(0o600)
        store=WitnessStore.provision(root/'registry.db',key,prepare_initial(ca,crl))
        anchor.initialize(fresh_commitment(store,identity)[1],owner_secret=owner)
    else:
        with (root/'index.auth').open('rb') as inp:
            index=inp.read(33)
        anchor=RecoverableAnchor(root/'history.json',identity,NativeNV(root/'tpm.sock',index),journal_key=(root/'nv-journal.key').read_bytes())
        store=WitnessStore(root/'registry.db',(root/'key').read_bytes(),{_scope(ca)})
    witness=RecoverableWitness(store,anchor,journal_key=(root/'witness-journal.key').read_bytes())
    r=RecoverableCRL(witness,ca_file=ca,directory=root/'lists')
    if initialize: r.stage(crl)
    return r

if __name__=='__main__':
    base=Path(sys.argv[1]); role=sys.argv[2]; mode=sys.argv[3]
    r=registry(base,role,initialize=mode=='init')
    w=r.witness; a=w.anchor
    initial=prepare_initial(r.ca,base/'certs'/'good.crl')
    # Independent synthetic predecessor from the original signed fixture.
    prior=(0,_commitment(a.identity,{s:(0,d) for s,d in initial.items()}))
    revoked=base/'certs'/'revoked.crl'
    if mode=='init':
        assert w.read(r.scope)[0]==0
    elif mode=='revoke':
        assert r.rotate(revoked)[0]==1
    elif mode in ('interrupt','interrupt_before'):
        previous=a.nv.read()
        original=w.local.read(r.scope)
        obj,method=(a,'write') if mode=='interrupt' else (a.nv,'extend')
        with patch.object(obj,method,side_effect=OSError('synthetic interruption')):
            try: r.rotate(revoked)
            except OSError: pass
            else: raise AssertionError('interruption unexpectedly admitted')
        assert (a.nv.read()!=previous)==(mode=='interrupt')
        assert w.local.read(r.scope)==original
        assert w.intent.exists() and a.intent.exists()
        try: w.read(r.scope)
        except PermissionError: pass
        else: raise AssertionError('pending state unexpectedly admitted')
    elif mode in ('recover_before','recover_after'):
        previous=a.nv.read()
        with patch.object(a.nv,'extend',side_effect=AssertionError('recovery NV write')):
            outcome,receipt=r.recover(expected=prior)
        assert a.nv.read()==previous
        committed=mode=='recover_after'
        assert outcome==('committed' if committed else 'not_committed')
        assert receipt[0]==int(committed)
        assert not w.intent.exists() and not a.intent.exists()
    else:
        raise ValueError('invalid operation')
