"""Private standalone Windows Tk Desktop lab setup; no registry or task writes."""
import argparse
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import uuid

SHA = re.compile(r"[a-f0-9]{64}")
LINE = re.compile(r"([a-f0-9]{64})  ((?:runtime|vendor|app)/[A-Za-z0-9_+./-]+)")
LAB = "qryptpath-desktop-setup-lab-v1"
REQUIRED = {"runtime/python.exe", "runtime/python314._pth", "runtime/dlls/_tkinter.pyd", "app/qryptpath/offline_planner.py"}
PTH = ["Lib.zip", "DLLs", ".", r"..\vendor", r"..\app"]
RESERVED = re.compile(r"(?i)AUX|NUL|PRN|CON|COM[0-9]|LPT[0-9]")


def no_links(path):
    path = path.absolute()
    if path.resolve(strict=False) != path:
        raise ValueError("non-canonical or redirected path")
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if item.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("filesystem indirection refused")
    return path


def safe(name):
    names = name.split("/")
    if any(p in ("", ".", "..") or p.endswith(".") or RESERVED.fullmatch(p.split(".")[0]) for p in names):
        raise ValueError("unsafe entry path")
    return names


def plain(path):
    p = no_links(path)
    if not stat.S_ISREG(p.stat().st_mode):
        raise ValueError("file required")
    return p


def validate_payload(path, pin, dest=None):
    path = no_links(path)
    if not SHA.fullmatch(pin):
        raise ValueError("exact payload manifest hash required")
    manifest = plain(path / "SHA256SUMS").read_bytes()
    if len(manifest) > 1024 * 1024 or sha256(manifest).hexdigest() != pin:
        raise ValueError("payload manifest pin mismatch")
    entries = {}
    for line in manifest.decode("ascii").splitlines():
        m = LINE.fullmatch(line)
        if not m:
            raise ValueError("invalid payload record")
        digest, name = m.groups()
        safe(name)
        if name.casefold() in entries:
            raise ValueError("duplicate path")
        entries[name.casefold()] = name,digest
    if not REQUIRED.issubset(entries) or len(entries) > 3000:
        raise ValueError("incomplete payload")
    ready = plain(path / "READY").read_bytes()
    if not re.fullmatch(rb"commit=[a-f0-9]{40}\nmanifest_sha256=[a-f0-9]{64}\nfiles=[0-9]+\n", ready):
        raise ValueError("invalid stage receipt")
    if int(ready.splitlines()[-1].split(b"=")[1]) != len(entries):
        raise ValueError("stage receipt count mismatch")
    observed = {}
    for item in path.rglob("*"):
        no_links(item)
        if item.is_dir():
            continue
        name = item.relative_to(path).as_posix()
        if name in ("SHA256SUMS", "READY"):
            continue
        if name.casefold() in observed:
            raise ValueError("duplicate physical path")
        observed[name.casefold()] = item
    if entries.keys() != observed.keys():
        raise ValueError("payload inventory mismatch")
    total = 0
    for key, (name, digest) in entries.items():
        item = plain(observed[key])
        size = item.stat().st_size
        total += size
        if size > 48*1024*1024 or total > 128*1024*1024:
            raise ValueError("oversize payload")
        raw = item.read_bytes()
        if len(raw) != size or sha256(raw).hexdigest() != digest:
            raise ValueError("payload hash mismatch")
        if key == "runtime/python314._pth" and raw.decode("ascii").splitlines() != PTH:
            raise ValueError("unexpected runtime policy")
        if dest is not None:
            file = dest.joinpath(*safe(name))
            file.parent.mkdir(parents=True, exist_ok=True)
            with file.open("xb") as out:
                out.write(raw)
                out.flush()
                os.fsync(out.fileno())
    if dest is not None:
        for n,b in (("SHA256SUMS",manifest),("READY",ready)):
            with (dest/n).open("xb") as out:
                out.write(b)
                out.flush()
                os.fsync(out.fileno())
    # READY is a producer declaration, not covered by the payload manifest pin.
    return dict(files=len(entries), declared_commit=ready.splitlines()[0].decode().split("=")[1])


def root_paths(lab, data):
    lab, data = no_links(lab), no_links(data)
    if lab == data or lab in data.parents or data in lab.parents or not data.is_dir():
        raise ValueError("existing independent data directory required")
    if not lab.name.startswith("QryptPath-DesktopSetup-Lab-") or lab.parent != data.parent:
        raise ValueError("named disposable lab and sibling data required")
    return lab,data


@contextmanager
def take_lock(root, name="installer.lock"):
    # A closed handle releases the native byte lock.
    import msvcrt
    target = root / name
    no_links(target)
    with target.open("a+b") as stream:
        if stream.tell() == 0:
            stream.write(b"\0")
            stream.flush()
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise ValueError("Desktop or installation operation already active") from exc
        try:
            yield
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


def save(root, state):
    target = no_links(root / "active.json")
    pending = root / ("pending-" + uuid.uuid4().hex)
    with pending.open("x", encoding="ascii", newline="\n") as stream:
        json.dump(state, stream, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(pending,target)


def load(root, data):
    raw = plain(root / "active.json").read_bytes()
    if len(raw)>4096:
        raise ValueError("oversize activation receipt")
    state = json.loads(raw)
    if (type(state) is not dict or set(state) != {"lab","data","active","previous"}
            or state["lab"] != LAB or Path(state["data"]) != data
            or any(v is not None and (not isinstance(v,str) or not SHA.fullmatch(v))
                   for v in (state["active"],state["previous"]))):
        raise ValueError("invalid activation receipt")
    return state


def operate(operation, lab, data, payload=None, pin=None):
    if os.name != "nt":
        raise ValueError("Windows lab required")
    root,data = root_paths(lab,data)
    if operation == "init":
        root.mkdir(exist_ok=False)
        (root / "slots").mkdir()
        state = dict(lab=LAB,data=str(data),active=None,previous=None)
        save(root,state)
        return state
    if not root.is_dir():
        raise ValueError("fresh lab not initialized")
    with take_lock(root), take_lock(root, "desktop.lock"):
        state = load(root,data)
        slots = no_links(root / "slots")
        current = state["active"]
        if operation in ("install","upgrade"):
            slots.mkdir(exist_ok=True)
            if (current is not None) != (operation=="upgrade") or pin==current:
                raise ValueError("unexpected activation state")
            if not pin or not SHA.fullmatch(pin) or payload is None:
                raise ValueError("pinned payload required")
            payload = no_links(payload)
            if any(payload == p or p in payload.parents or payload in p.parents for p in (root,data)):
                raise ValueError("payload must be independent from lab and data")
            slot = no_links(slots/pin)
            if not slot.exists():
                staging = slots/("staging-"+uuid.uuid4().hex)
                staging.mkdir()
                validate_payload(payload,pin,staging)
                validate_payload(staging,pin)
                staging.rename(slot)
            validate_payload(slot,pin)
            if current:
                validate_payload(slots/current,current)
            state["previous"],state["active"] = current,pin
            save(root,state)
        elif operation=="rollback":
            previous=state["previous"]
            if not current or not previous:
                raise ValueError("prior activation unavailable")
            validate_payload(slots/previous,previous)
            validate_payload(slots/current,current)
            state["active"],state["previous"] = previous,current
            save(root,state)
        elif operation=="uninstall":
            if not current:
                raise ValueError("no active application")
            validate_payload(slots/current,current)
            state["active"],state["previous"] = None,None
            save(root,state)
            # Retire the lab-only payload directory after deactivation; keep all data and old bits.
            retired = no_links(root/("retired-"+uuid.uuid4().hex))
            slots.rename(retired)
        elif operation!="inspect":
            raise ValueError("unsupported operation")
        if state["active"]:
            validate_payload(slots/state["active"],state["active"])
        return state


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("operation",choices=("init","install","upgrade","rollback","uninstall","inspect","launch","launch-check","child-launch","child-check"))
    p.add_argument("--lab",type=Path,required=True)
    p.add_argument("--data",type=Path,required=True)
    p.add_argument("--payload",type=Path)
    p.add_argument("--manifest-sha256")
    p.add_argument("--child-pin")
    a=p.parse_args()
    try:
        if a.operation in ("launch","launch-check"):
            result=operate("inspect",a.lab,a.data)
            if not result["active"]:
                raise ValueError("no active Desktop")
            slot=no_links(a.lab.absolute()/"slots"/result["active"])
            runtime=slot/"runtime"
            env=dict(os.environ)
            for key in tuple(env):
                if key.upper().startswith("PYTHON") or key.upper() in {"TCL_LIBRARY","TK_LIBRARY","TCLLIBPATH"}:
                    del env[key]
            if a.operation=="launch-check":
                args=[str(runtime/"python.exe"),"-I","-B",str(slot/"app/desktop_installer.py"),"child-check"]
            else:
                args=[str(runtime/"pythonw.exe"),"-I","-B",str(slot/"app/desktop_installer.py"),"child-launch"]
            args += ["--lab",str(a.lab.absolute()),"--data",str(a.data.absolute()),"--child-pin",result["active"]]
            return subprocess.run(args,cwd=slot,env=env).returncode
        if a.operation in ("child-launch","child-check"):
            root,data=root_paths(a.lab,a.data)
            # The actual Desktop process, not its bootstrap parent, owns this lock.
            with take_lock(root,"desktop.lock"):
                if not a.child_pin or load(root,data)["active"] != a.child_pin:
                    raise ValueError("activation changed before launch")
                own=no_links(Path(__file__).absolute())
                if own != root/"slots"/a.child_pin/"app"/"desktop_installer.py":
                    raise ValueError("Desktop launcher path differs from the active slot")
                if a.operation=="child-check":
                    from desktop_gui_check import main as check
                    check()
                else:
                    import runpy
                    runpy.run_module("qryptpath.offline_planner",run_name="__main__")
            return 0
        result=operate(a.operation,a.lab,a.data,a.payload,a.manifest_sha256)
    except (ValueError,OSError) as exc:
        print(f"Private lab installation refused: {exc}",file=sys.stderr)
        return 2
    result.pop("data",None)
    print(json.dumps(result,sort_keys=True))
    return 0


if __name__=="__main__":
    raise SystemExit(main())
