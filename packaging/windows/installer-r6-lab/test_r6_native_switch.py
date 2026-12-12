import datetime as dt
from pathlib import Path
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from r6_native_switch import ARTIFACT_PINS, backup, check_backup, key, manifest, move, root, run, state_hash, switch, which

r=root()
active=r/"active"/"app"
data=active.parent/"app-data"
observed={}
timing={}
for name in ARTIFACT_PINS:manifest(r/name/"app",name)
assert not active.parent.exists()
active.parent.mkdir()
move(r/"R8"/"app",active)
one,timing["R8_collect_ms"]=run(active,"--collect")
assert one["complete"] and one["sequence"]==1
observed["original_R8_real_extracted_payload_collect"]=True
before=state_hash(data)
task=Path(__file__).with_name("r6_native_switch.py")
def cli(*args):
    return subprocess.run([sys.executable,"-I","-B",str(task),*args],capture_output=True,
                          text=True,timeout=90,creationflags=subprocess.CREATE_NO_WINDOW)
for label,code,verdict in (("prepared",91,"aborted"),("old-moved",92,"aborted"),("new-moved",93,"committed")):
    p=cli("switch","R9",label)
    assert p.returncode==code,(label,p.returncode,p.stderr[-1600:])
    repaired=cli("recover")
    assert repaired.returncode==0 and repaired.stdout.strip()==verdict,(repaired.returncode,repaired.stderr[-1600:])
    assert state_hash(data)==before
    assert which(active)==("R9" if verdict=="committed" else "R8")
    observed["crash_at_"+label]=verdict
assert check_backup(r/"backup-R8-R9-1",key(data))["files"]==before
two,timing["R9_collect_ms"]=run(active,"--collect")
assert two["complete"] and two["sequence"]==2
assert switch(r,"R10")=="committed" and which(active)=="R10"
assert check_backup(r/"backup-R9-R10-2",key(data))["sequence"]==2
three,timing["R10_collect_ms"]=run(active,"--collect")
assert three["complete"] and three["sequence"]==3
assert [one["count"],two["count"],three["count"]]==[91]*3
observed["real_R8_R9_R10_code_updates_and_live_generations"]=[1,2,3]
observed["encrypted_key_unchanged"]=state_hash(data)["secure-key.dpapi"]==before["secure-key.dpapi"]
observed["two_authentic_prior_backups_verified"]=True
try:switch(r,"R9")
except ValueError as e:assert str(e)=="no write-enabled downgrade"
else:raise AssertionError("unqualified write-enabled downgrade")
observed["reverse_switch_never_replaces_current_database"]=which(active)=="R10" and run(active)[0]["latest_sequence"]==3
assert observed["encrypted_key_unchanged"] and observed["reverse_switch_never_replaces_current_database"]
from json import dumps
print(dumps(dict(utc=dt.datetime.now(dt.timezone.utc).isoformat(),platform="Windows native",
    checks=observed,timings_ms=timing,installer_shas=ARTIFACT_PINS,certificates=91,
    setup_install_core=True,interactive_setup_ui=False,scheduler_participated=False,
    scope="exact installer Install methods, code switch in separate PC lab"),sort_keys=True))
