"""Private installer lifecycle replay on two admitted, immutable runtime stages."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch
import install_runtime_lab as installer

HERE=Path(__file__).resolve().parent
SCRIPT=HERE/"install_runtime_lab.py"


def hashfile(path):
    return sha256(path.read_bytes()).hexdigest()


def state_hashes(path):
    return {x.relative_to(path).as_posix():hashfile(x) for x in path.rglob("*") if x.is_file()}


def setup_cli(op,lab,data,payload=None,pin=None,rc=0):
    cmd=[sys.executable,"-B",str(SCRIPT),op,"--lab",str(lab),"--data",str(data)]
    if payload is not None:
        cmd+=["--payload",str(payload),"--manifest-sha256",pin]
    got=subprocess.run(cmd,capture_output=True,text=True,timeout=120)
    if got.returncode!=rc:
        raise RuntimeError(f"{op}: rc={got.returncode}; {got.stderr[-1400:]}")
    if rc:
        print(f"{op}: refusal rc={rc}",flush=True)
        return None
    x=json.loads(got.stdout)
    print(f"{op}: rc=0; active={(x['active'] or 'deactivated')[:12]}",flush=True)
    return x


def fixture(stage,action,data):
    proc=subprocess.run([str(stage/"runtime/python.exe"),"-E","-s","-B",str(HERE/"native_fixture.py"),
        action,str(data)],capture_output=True,text=True,timeout=75)
    if proc.returncode:
        raise RuntimeError(f"{action}: native rc={proc.returncode}: {proc.stderr[-1800:]}")
    print(f"{action}: rc=0; {proc.stdout.strip()}",flush=True)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("old_stage", type=Path)
    p.add_argument("new_stage", type=Path)
    a=p.parse_args()
    old,new=(arg.resolve(strict=True) for arg in (a.old_stage,a.new_stage))
    old_pin,new_pin=(hashfile(x/"SHA256SUMS") for x in (old,new))
    if old_pin==new_pin:
        raise ValueError("distinct admitted payload versions required")
    print(f"payload_A={old_pin}; payload_B={new_pin}",flush=True)
    with tempfile.TemporaryDirectory(prefix="qryptpath-installer-lifecycle-") as d:
        root=Path(d)
        lab=root/"QryptPath-RuntimeInstaller-Lab-01"
        data=root/"isolated-encrypted-data"
        data.mkdir()
        setup_cli("init",lab,data)
        v1=setup_cli("install",lab,data,old,old_pin)
        assert v1["active"]==old_pin and v1["previous"] is None
        fixture(lab/"slots"/old_pin,"collect",data)
        original=state_hashes(data)
        assert len(original)>=5
        # A different authenticated package cannot be substituted under A's pin.
        setup_cli("upgrade",lab,data,new,"0"*64,rc=2)
        assert setup_cli("inspect",lab,data)["active"]==old_pin
        assert state_hashes(data)==original
        # Deterministic interruption before the single activation record commit.
        with patch.object(installer,"save",side_effect=OSError("simulated pre-commit interruption")):
            try:
                installer.operate("upgrade",lab,data,new,new_pin)
            except OSError as exc:
                assert str(exc)=="simulated pre-commit interruption"
            else:
                raise AssertionError("interruption fixture not reached")
        assert setup_cli("inspect",lab,data)["active"]==old_pin
        assert state_hashes(data)==original
        print("pre_activation_interruption: prior active and encrypted data preserved",flush=True)
        v2=setup_cli("upgrade",lab,data,new,new_pin)
        assert v2["active"]==new_pin and v2["previous"]==old_pin
        fixture(lab/"slots"/new_pin,"read",data)
        assert state_hashes(data)==original
        rollback=setup_cli("rollback",lab,data)
        assert rollback["active"]==old_pin and rollback["previous"]==new_pin
        fixture(lab/"slots"/old_pin,"read",data)
        assert state_hashes(data)==original
        gone=setup_cli("uninstall",lab,data)
        assert gone["active"] is None and not (lab/"slots").exists()
        retired=list(lab.glob("retired-*"))
        assert len(retired)==1 and (retired[0]/old_pin/"READY").is_file()
        fixture(new,"read",data)
        assert state_hashes(data)==original
        print(f"unchanged_data_files={len(original)}; active_runtime_absent=true; reversible_retirement=true",flush=True)
    print("Windows private installer lifecycle: 6 verified checkpoints, including refusal and simulated interruption")


if __name__=="__main__":
    main()
