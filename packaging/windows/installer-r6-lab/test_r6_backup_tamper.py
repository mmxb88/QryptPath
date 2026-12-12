"""Reject one corrupted lab backup copy; never modify the original."""
from pathlib import Path
import json
import shutil
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from r6_native_switch import check_backup,key,root,state_hash,run
r=root()
live=r/"active"/"app-data"
old=r/"backup-R9-R10-2"
copy=r/"disposable-tamper-check"
before=state_hash(live)
ma=state_hash(old)
k=key(live)
assert check_backup(old,k)["sequence"]==2
shutil.copytree(old,copy)
with (copy/"inventory-r3.sqlite3").open("r+b") as f:
    value=f.read(1)
    f.seek(0)
    f.write(bytes([value[0]^1]))
try:check_backup(copy,k)
except ValueError as e:assert str(e)=="authenticated backup content mismatch"
else:raise AssertionError("altered backup admitted")
assert state_hash(live)==before and state_hash(old)==ma
assert run(r/"active"/"app")[0]["latest_sequence"]==3
print(json.dumps(dict(rejected_corrupted_disposable_backup=True,canonical_and_original_backup_unchanged=True,latest_generation=3)))
