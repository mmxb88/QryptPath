"""Old versus new prepared-call path, same cipher build and exact fixture."""
import json,secrets,tempfile
from pathlib import Path
from mixed_index_04 import run
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
from qryptpath.quality_bulk_cipher_05 import BulkEncryptedQualityIndex05

out=[]
# Keep both encryption controls enabled. This is an opt-in alternative to the
# candidate index, not a provider downgrade or a public performance guarantee.
for cls in (EncryptedQualityIndex,BulkEncryptedQualityIndex05):
    key=secrets.token_bytes(32)
    def factory(path,tenant,*,create=False,authorized=False):
        return cls(path,tenant,key=key,create=create,authorized=authorized)
    with tempfile.TemporaryDirectory(prefix="quality05-bulk-") as td:
        result=run(factory,100000,0,Path(td),require_cipher=True)
        out.append(dict(mode=cls.__name__,**result))
assert {(r["records"],r["exact_provenance_links"],r["cipher_version"]) for r in out}=={(100000,101500,"4.20.0 community")}
print(json.dumps(out,indent=2,sort_keys=True))
