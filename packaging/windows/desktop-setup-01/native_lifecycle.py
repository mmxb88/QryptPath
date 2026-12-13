"""Discrete native Setup lifecycle against fresh Windows laboratory roots."""
import argparse
import ctypes
from ctypes import wintypes as w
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


def wait_window(exe, owner):
    user=ctypes.WinDLL("user32",use_last_error=True)
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.OpenProcess.argtypes=[w.DWORD,w.BOOL,w.DWORD]
    kernel.OpenProcess.restype=w.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes=[w.HANDLE,w.DWORD,w.LPWSTR,ctypes.POINTER(w.DWORD)]
    kernel.CloseHandle.argtypes=[w.HANDLE]
    user.IsWindowVisible.argtypes=[w.HWND]
    user.GetWindowTextW.argtypes=[w.HWND,w.LPWSTR,ctypes.c_int]
    user.GetWindowThreadProcessId.argtypes=[w.HWND,ctypes.POINTER(w.DWORD)]
    user.PostMessageW.argtypes=[w.HWND,w.UINT,w.WPARAM,w.LPARAM]
    found=[]
    @ctypes.WINFUNCTYPE(w.BOOL,w.HWND,w.LPARAM)
    def visit(hwnd, _):
        name=ctypes.create_unicode_buffer(256)
        if not user.IsWindowVisible(hwnd) or not user.GetWindowTextW(hwnd,name,len(name)) or not (name.value.startswith("QryptPath") and "Planification" in name.value):
            return True
        pid=w.DWORD()
        user.GetWindowThreadProcessId(hwnd,ctypes.byref(pid))
        process=kernel.OpenProcess(0x1000,False,pid.value)
        if process:
            try:
                buf=ctypes.create_unicode_buffer(4096)
                size=w.DWORD(len(buf))
                if kernel.QueryFullProcessImageNameW(process,0,buf,ctypes.byref(size)) and Path(buf.value)==exe:
                    found.append(hwnd)
            finally:
                kernel.CloseHandle(process)
        return True
    deadline=time.monotonic()+75
    while owner.poll() is None and time.monotonic()<deadline:
        user.EnumWindows(visit,0)
        if len(found)==1:
            return user,found[0]
        if len(found)>1:
            raise RuntimeError("expected one isolated lab Desktop window")
        time.sleep(.2)
    raise RuntimeError("native lab Desktop window was not observed")


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("setup_a",type=Path);p.add_argument("setup_b",type=Path)
    p.add_argument("stage_a",type=Path);p.add_argument("stage_b",type=Path)
    p.add_argument("--qualification-source",type=Path)
    p.add_argument("--qualification-runner",type=Path)
    p.add_argument("--qualification-logs",type=Path)
    a=p.parse_args()
    qargs=(a.qualification_source,a.qualification_runner,a.qualification_logs)
    if any(qargs) and not all(qargs): p.error("complete installed qualification arguments required")
    qualification_codes=[]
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
        # Launch the real planner, identify its visible HWND by exact private executable,
        # and request ordinary close only for that window after testing maintenance.
        with subprocess.Popen([str(a_path),"launch",str(lab),str(data)],env=env) as owner:
            user,hwnd=wait_window(lab/"slots"/pa/"runtime/pythonw.exe",owner)
            try:
                run([b_path,"upgrade",lab,data],"Upgrade with native Desktop open refused",expected=2,env=env)
                assert active(lab)==pa and snap(data)==data_hashes
            finally:
                assert user.PostMessageW(hwnd,0x0010,0,0)
            assert owner.wait(timeout=30)==0
        print("native_open_window_refusal=true; ordinary_close=true",flush=True)
        # An injected exception before activation uses actual native copy/verify logic.
        fault=("import desktop_installer as i, sys; from pathlib import Path; "
               "from unittest.mock import patch; "
               "p=patch.object(i,'save',side_effect=OSError('test pre-activation interruption')); p.start(); "
               "i.operate('upgrade',Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])")
        run([st2/"runtime/python.exe","-I","-B","-c",fault,lab,data,st2,pb],
            "Synthetic interruption before activation",expected=1,env=env)
        assert active(lab)==pa and snap(data)==data_hashes
        # Die after the actual os.replace commits activation, before returning an ACK.
        # Open a fresh Setup process to observe the result, never replay the mutation.
        committed=("import desktop_installer as i, os, sys; from pathlib import Path; "
                   "save=i.save; i.save=lambda *a:(save(*a),os._exit(83)); "
                   "i.operate('upgrade',Path(sys.argv[1]),Path(sys.argv[2]),Path(sys.argv[3]),sys.argv[4])")
        run([st2/"runtime/python.exe","-I","-B","-c",committed,lab,data,st2,pb],
            "Native process exit after durable receipt replace",expected=83,env=env)
        run([b_path,"inspect",lab,data],"Fresh Setup independently inspects B",env=env)
        assert active(lab)==pb and snap(data)==data_hashes
        run([b_path,"rollback",lab,data],"Recover to A after lost activation ACK",env=env)
        assert active(lab)==pa and snap(data)==data_hashes
        run([b_path,"upgrade",lab,data],"Setup B / ordinary upgrade",env=env)
        assert active(lab)==pb and snap(data)==data_hashes
        run([b_path,"launch-check",lab,data],"Actual Tk launch and report from upgraded B",env=env)
        native_fixture(lab/"slots"/pb/"runtime","read",data,env)
        if all(qargs):
            console=lab/"slots"/pb/"runtime/python.exe"
            # Independent Git proof harness uses a reviewed test source checkout.
            # The installed interpreter and application are still isolated by -I/_pth.
            test_env=dict(env)
            test_env["PATH"]=os.environ["PATH"]
            for kind in ("planner","target"):
                log=a.qualification_logs/("installed-"+kind+".log")
                started=time.monotonic()
                with log.open("xb") as output:
                    process=subprocess.run([str(console),"-I","-B",str(a.qualification_runner),
                        str(a.qualification_source),kind],env=test_env,stdout=output,stderr=subprocess.STDOUT,timeout=480)
                qualification_codes.append(process.returncode)
                print(f"installed {kind}: code={process.returncode}; elapsed_ms={(time.monotonic()-started)*1000:.1f}",flush=True)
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
    if any(qualification_codes):
        raise SystemExit(1)


if __name__=="__main__":
    main()
