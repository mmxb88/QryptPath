"""Discrete native Setup lifecycle against fresh Windows laboratory roots."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]


def pin(p):return sha256(p.read_bytes()).hexdigest()


def run(cmd,label,expected=0,env=None):
    t=time.monotonic()
    x=subprocess.run([str(v) for v in cmd],capture_output=True,text=True,timeout=210,env=env)
    if x.returncode!=expected:
        raise RuntimeError(f"{label} code={x.returncode}: {x.stderr[-1800:]} {x.stdout[-400:]}")
    print(f"{label}: code={x.returncode}; elapsed_ms={(time.monotonic()-t)*1000:.1f}",flush=True)
    if x.stdout.strip():
        print(x.stdout.strip(),flush=True)
    return x.stdout


def snap(data):
    return {p.relative_to(data).as_posix():pin(p) for p in data.rglob("*") if p.is_file()}


def active(lab):
    return json.loads((lab/"active.json").read_text())["active"]


def native_fixture(runtime,action,data,env):
    fixture=ROOT/"packaging/windows/runtime-lab-installer-01/native_fixture.py"
    run([runtime/"python.exe","-I","-B",fixture,action,data],f"native-{action}",env=env)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("setup_a",type=Path);p.add_argument("setup_b",type=Path)
    p.add_argument("stage_a",type=Path);p.add_argument("stage_b",type=Path)
    a=p.parse_args()
    a_path,b_path,st1,st2=[x.resolve(strict=True) for x in (a.setup_a,a.setup_b,a.stage_a,a.stage_b)]
    pa,pb=[pin(st/"SHA256SUMS") for st in (st1,st2)]
    assert pa!=pb
    with tempfile.TemporaryDirectory(prefix="private-qryptpath-desktop-setup-") as folder:
        temp=Path(folder)
        lab=temp/"QryptPath-DesktopSetup-Lab-01"
        data=temp/"data-synthetic-private"
        data.mkdir()
        fake=temp/"foreign-modules";fake.mkdir()
        (fake/"qryptpath.py").write_text('raise RuntimeError("test marker must never load")')
        # Setup and the installed app must not rely on the user's Python PATH.
        env=dict(os.environ,PATH=str(Path(os.environ["WINDIR"])/"System32"),
                 PYTHONPATH=str(fake),TCL_LIBRARY=str(fake),TK_LIBRARY=str(fake))
        run([a_path,"install",lab,data],"Setup A / install",env=env)
        assert active(lab)==pa
        run([a_path,"launch-check",lab,data],"First actual Tk launch and report from installed A",env=env)
        native_fixture(lab/"slots"/pa/"runtime","collect",data,env)
        data_hashes=snap(data)
        assert len(data_hashes)>=9
        # An injected exception before activation uses actual native copy/verify logic.
        fault=("import desktop_installer as i, sys; from pathlib import Path; "
               "from unittest.mock import patch; "
               "p=patch.object(i,'save',side_effect=OSError('test pre-activation interruption')); p.start(); "
               "i.operate('upgrade',Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])")
        run([st2/"runtime/python.exe","-I","-B","-c",fault,lab,data,st2,pb],
            "Synthetic interruption before activation",expected=1,env=env)
        assert active(lab)==pa and snap(data)==data_hashes
        run([b_path,"upgrade",lab,data],"Setup B / upgrade",env=env)
        assert active(lab)==pb and snap(data)==data_hashes
        run([b_path,"launch-check",lab,data],"Actual Tk launch and report from upgraded B",env=env)
        native_fixture(lab/"slots"/pb/"runtime","read",data,env)
        run([b_path,"rollback",lab,data],"Setup B / rollback",env=env)
        assert active(lab)==pa and snap(data)==data_hashes
        native_fixture(lab/"slots"/pa/"runtime","read",data,env)
        run([b_path,"uninstall",lab,data],"Setup B / uninstall",env=env)
        assert active(lab) is None and not (lab/"slots").exists()
        assert snap(data)==data_hashes
        native_fixture(st2/"runtime","read",data,env)
        assert snap(data)==data_hashes
        run([b_path,"launch-check",lab,data],"Launch after uninstall refused",expected=2,env=env)
        print(f"prior_checkpoint_dpapi_and_data_files_unchanged={len(data_hashes)}; active_binary_absent=true")
    print("Native Desktop Setup lifecycle passed, no system Python needed by Setup or installed planner")


if __name__=="__main__":
    main()
