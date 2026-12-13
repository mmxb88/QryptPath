"""Identify where same-build encryption changes costs; synthetic data only."""
import cProfile
import json
import pstats
import secrets
import tempfile
from pathlib import Path
from sqlcipher3 import dbapi2
from qryptpath import quality_index_03 as core
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
from mixed_index_04 import run

def main():
    out=[]
    for label in ("same_sqlcipher_build_plain","same_sqlcipher_build_encrypted"):
        # Real provider/client versions are identical. Unkeyed mode exists ONLY here to
        # isolate profiling effects, and never reads an existing/candidate/customer database.
        core.sqlite3=dbapi2
        with tempfile.TemporaryDirectory(prefix="qryptpath-cost-profile-") as td:
            folder=Path(td);key=secrets.token_bytes(32)
            def indexed(path,tenant,*,authorized=False,create=False):
                if label.endswith("_plain"):
                    return core.QualityIndex(path,tenant,authorized=authorized,create=create)
                return EncryptedQualityIndex(path,tenant,authorized=authorized,create=create,key=key)
            profile=cProfile.Profile()
            result=profile.runcall(run,indexed,10000,0,folder,False)
            with (folder/"mixed.db").open("rb") as f:
                encrypted_header=f.read(16)!=b"SQLite format 3\0"
            assert encrypted_header==label.endswith("_encrypted")
            stats=pstats.Stats(profile).stats
            stages=[]
            for (file,lineno,name),(primitive,alls,t,c,_callers) in stats.items():
                stages.append(dict(file=Path(file).name,method=name,calls=alls,self_s=t,total_s=c))
            stages=sorted(stages,key=lambda d:d["self_s"],reverse=True)[:12]
            out.append(dict(mode=label,opaque_header=encrypted_header,metrics=result,highest_self_time=stages))
    assert out[0]["metrics"]["sqlite"]==out[1]["metrics"]["sqlite"]
    assert out[0]["metrics"]["exact_provenance_links"]==out[1]["metrics"]["exact_provenance_links"]
    print(json.dumps(dict(note="synthetic same build cProfile; mode also differs in memory/security and schema, no security knob weakened",runs=out),indent=2))
if __name__=="__main__":main()
