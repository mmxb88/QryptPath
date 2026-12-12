"""Test accidental writes with exact local R7/R8 code against read-only lab snapshots."""
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import time

sys.path.insert(0, str(Path(sys.argv[1]).resolve(strict=True).parent))
from native_compat import EXPECTED, call, checked_unpack, protected_state, verify_tree
if os.name != "nt":
    raise SystemExit(2)
local = Path(os.environ["LOCALAPPDATA"]).resolve(strict=True)
source = local / "QryptPath-Installer-R4-Export-Lab" / "app-data"
if source.resolve(strict=True) != source or tuple(source.relative_to(local).parts) != ("QryptPath-Installer-R4-Export-Lab","app-data"):
    raise ValueError("outside exact retired R8 lab")
mtime = protected_state(source)
with tempfile.TemporaryDirectory(prefix="qryptpath-retired-r8-readonly-",dir=local) as temporary:
    temp = Path(temporary)
    for name in ["R7","R8"]:
        app = temp/name
        manifest = checked_unpack(Path.home()/EXPECTED[name][2],app,name)
        verify_tree(app,manifest)
        state = temp/(name+"-data")
        state.mkdir()
        for filename in ("inventory-r3.sqlite3","secure-key.dpapi"):
            p = source/filename
            if p.resolve(strict=True) != p:
                raise ValueError("unexpected redirected source")
            shutil.copy2(p, state/filename)
    folder = temp/"R7-data"
    db = folder/"inventory-r3.sqlite3"
    digest = protected_state(folder)
    r8, _ = call(temp/"R8")
    assert len(r8["tls_loopback_verified"]) == 2
    os.chmod(db, stat.S_IREAD)
    assert db.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
    try:
        r7,before_ms = call(temp/"R7")
        assert r7["latest_sequence"] == r8["latest_sequence"] and r7["history"] == r8["history"]
        start=time.perf_counter_ns()
        try:
            call(temp/"R7","--collect")
        except RuntimeError as exc:
            if str(exc) != "packaged entry refused: code 4":
                raise
        else:
            raise AssertionError("previous writer changed protected snapshot")
        refusal_ms = round((time.perf_counter_ns()-start)/1_000_000,3)
        again,after_ms = call(temp/"R7")
        assert again == r7 and protected_state(folder)==digest and protected_state(source)==mtime
        assert set(p.name for p in folder.iterdir()) == {"inventory-r3.sqlite3","secure-key.dpapi","single-run.lock"}
    finally:
        os.chmod(db, stat.S_IREAD | stat.S_IWRITE)
assert not temp.exists()
print(json.dumps(dict(utc=dt.datetime.now(dt.timezone.utc).isoformat(), platform="Windows native", app_r7="verified 267 files",
    app_r8="verified 270 files", generation=r8["latest_sequence"], certificates=r7["unique"], paired_r8_tls_observations=2,
    old_reader_exit=0, old_writer_exit=4, reader_before_ms=before_ms, writer_refusal_ms=refusal_ms, reader_after_ms=after_ms,
    original_and_copy_encrypted_state_unchanged=True, guard="NTFS read-only attribute on a disposable copy",
    candidate_restart_qualified=False, privilege_isolation=False, write_capable_rollback_approved=False,
    isolated_fixture_removed=True)))
