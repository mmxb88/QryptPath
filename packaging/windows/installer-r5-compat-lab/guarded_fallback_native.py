import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import time
import zipfile
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_compat import EXPECTED,checked_unpack,verify_tree,call,protected_state
from guarded_fallback import FILES,guarded_snapshot

def copy_state(src,dst):
    dst.mkdir()
    for n in FILES:shutil.copy2(src/n,dst/n)
    assert {p.name for p in dst.iterdir()}==set(FILES)

def refused(f,exc, message=None):
    try:f()
    except exc as err:
        if message is not None:assert str(err)==message
    else:raise AssertionError("operation unexpectedly succeeded")

def main():
    home=Path.home().resolve(strict=True)
    local=Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
    source=local/"QryptPath-Installer-R4-Export-Lab"/"app-data"
    assert home in local.parents and source.resolve(strict=True)==source
    assert {p.name for p in source.iterdir()}==set(FILES)|{"single-run.lock"}
    known=protected_state(source)
    EXPECTED["R9"]=(272,"ad6718dc033ddcf32f92b70aae8f4962e9e84ba9c2e3094e5a860027ecd8bddf".lower(),
                    "QryptPath-UB-R9-PQ-evidence/build-pilot/payload.zip")
    setup=home/"QryptPath-UB-R9-PQ-evidence/build-pilot/QryptPath-Setup-R5.exe"
    assert hashlib.sha256(setup.read_bytes()).hexdigest()=="59c0c1c09cd45b332c207586af3e68bf79753b91b948d86575510b4fb646e032"
    r={"utc":dt.datetime.now(dt.timezone.utc).isoformat(),"scope":"Windows native isolated exact payloads; no scheduler changes",
       "checks":{},"timings_ms":{},"payloads":{k:EXPECTED[k][:2] for k in ("R8","R9")}}
    out=r["checks"]; ms=r["timings_ms"]
    with tempfile.TemporaryDirectory(prefix="QryptPath-R9-guarded-fallback-",dir=local) as temp:
        root=Path(temp).resolve(strict=True)
        active=root/"active"; old=root/"readonly-fallback"
        for p in (active,old):p.mkdir()
        live=active/"app-data"; snapshot=old/"app-data"
        copy_state(source,live);copy_state(source,snapshot)
        before=protected_state(live); snap=protected_state(snapshot)
        assert before==snap==known==protected_state(source)
        assert not any((snapshot/n).stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY for n in FILES)
        for release,p in (("R8",old),("R9",active)):
            m=checked_unpack(home/EXPECTED[release][2],p/"app",release)
            verify_tree(p/"app",m)
        out["exact_R8_R9_payloads_and_setup_match"]=True
        with guarded_snapshot(root,snapshot,live):
            prev,ms["old_read"]=call(old/"app")
            newer,ms["new_read"]=call(active/"app")
            assert prev["latest_sequence"]==newer["latest_sequence"]
            assert prev["history"]==newer["history"]
            assert prev["tls_loopback_verified"]==newer["tls_loopback_verified"] and len(newer["tls_loopback_verified"])==2
            out["R9_authenticates_R8_generation_and_TLS"]=True
            start=time.perf_counter_ns()
            refused(lambda:call(old/"app","--collect"),RuntimeError,"packaged entry refused: code 4")
            ms["old_writer_refusal"]=round((time.perf_counter_ns()-start)/1e6,3)
            refused(lambda:(snapshot/FILES[0]).open("r+b"),PermissionError)
            refused(lambda:(snapshot/FILES[1]).open("r+b"),PermissionError)
            out["old_collection_and_both_direct_writes_refused"]=True
            again,_=call(old/"app")
            assert again==prev and protected_state(snapshot)==snap and protected_state(live)==before
            out["old_reader_usable_both_ledgers_unchanged"]=True
            generation,ms["R9_collection"]=call(active/"app","--collect")
            assert generation["complete"] is True and generation["sequence"]>prev["latest_sequence"]
            actual,ms["new_read_after_collection"]=call(active/"app")
            assert actual["latest_sequence"]==generation["sequence"]
            assert protected_state(live)[0]==before[0] and protected_state(live)[1]!=before[1]
            assert call(old/"app")[0]==prev and protected_state(snapshot)==snap
            assert protected_state(source)==known
            out["R9_advances_while_old_snapshot_preserves_TLS"]=True
            r["generations"]=[prev["latest_sequence"],actual["latest_sequence"]]
            r["certificates"]=actual["unique"]
            r["tls_retained_in_detached_snapshot"]=len(prev["tls_loopback_verified"])
            r["new_head_reobserved_tls_count"]=len(actual.get("tls_loopback_verified",[]))
        with (snapshot/FILES[0]).open("r+b"):
            pass
        assert protected_state(snapshot)==snap
        out["handles_released_after_guard"]=True
    assert not Path(temp).exists()
    out["isolated_fixture_removed"]=True
    print(json.dumps(r,sort_keys=True))
if __name__=="__main__":main()
