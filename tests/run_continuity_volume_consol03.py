"""One bounded, native Linux measurement; not integrated Desktop/Windows qualification."""
import hashlib
import json
import os
from pathlib import Path
import platform
import resource
import secrets
import tempfile
import time
from sqlcipher3 import dbapi2
from test_continuity_consol03 import create, head
from qryptpath.continuity_consol03 import stage_next, verify_candidate
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def run():
    started=time.perf_counter()
    with tempfile.TemporaryDirectory() as work:
        base=Path(work); s=base/"snapshot";o=base/"out"
        s.mkdir(mode=0o700);o.mkdir(mode=0o700)
        a=s/"source.qpi"; b=o/"candidate-g2.qpi"
        old=secrets.token_bytes(32);new=secrets.token_bytes(32)
        create(a,old,v=2)
        with dbapi2.connect(str(a)) as db:
            db.execute('PRAGMA key="x\''+old.hex()+'\'"')
            cipher_version=db.execute("PRAGMA cipher_version").fetchone()[0]
            for i in range(384):
                # Fictional evidence payload; no filesystem, process, or user inventory read.
                value=hashlib.shake_256(f"QryptPath fixture {i}".encode()).digest(65536)
                db.execute("INSERT INTO source VALUES(?,?,?)",(hashlib.sha256(value).hexdigest(),value,len(value)))
            db.commit()
        db.close()
        size=a.stat().st_size
        assert size>16*1024*1024
        t=time.perf_counter(); g=stage_next(a,o,"lab1",1,old,new,authorized=True,recheck=lambda:True)
        stage=round(time.perf_counter()-t,4)
        k=Ed25519PrivateKey.generate(); challenge=secrets.token_bytes(32); msg,sig=head(k,g,challenge)
        t=time.perf_counter()
        r=verify_candidate(b,g,new,msg,sig,k.public_key().public_bytes_raw(),challenge)
        verify=round(time.perf_counter()-t,4)
        assert r=={"verified":True,"activated":False,"generation":2}
        with a.open("rb") as f:
            assert g.predecessor_sha256==hashlib.file_digest(f,"sha256").hexdigest()
        out={"scope":"native_linux_stage_only", "sqlcipher":cipher_version,"python":platform.python_version(),
             "kernel":platform.release(),"sourceBytes":size,"candidateBytes":b.stat().st_size,
             "fixturePayloads":384,"stageSeconds":stage,"verifySeconds":verify,
             "peakRssKiB":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
             "totalSeconds":round(time.perf_counter()-started,4),"activated":False}
        print(json.dumps(out,sort_keys=True))
if __name__=="__main__": run()
