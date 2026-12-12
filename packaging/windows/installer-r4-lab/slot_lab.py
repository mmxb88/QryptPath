"""Windows-only laboratory switch. Synthetic slots, never an installed app."""
import ctypes
import hashlib
import json
import msvcrt
import os
import stat
import subprocess
import sys
from contextlib import contextmanager
from pathlib import Path

SLOTS = {
    "old": (7, "1d6466d1fdded931c4e991e6c6518d1c2a0282fdda422f882bba6c021ea0a3a9"),
    "new": (8, "6af92b7c6d269a95889ac2a481889d64b49a7e532e14128f28e01bd36cddc60e"),
}
MARKER = b"qryptpath-r8-isolated-lab-v1\n"
FLOOR = 7
SCHEMA = 3
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
MOVE = ctypes.WinDLL("kernel32", use_last_error=True).MoveFileExW
MOVE.argtypes = (ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32)
MOVE.restype = ctypes.c_int


def wire(obj):
    return (json.dumps(obj, separators=(",", ":"), sort_keys=True) + "\n").encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def filesystem(root):
    mount = ctypes.create_unicode_buffer(32768)
    kind = ctypes.create_unicode_buffer(32)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    if not k.GetVolumePathNameW(str(root), mount, len(mount)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not k.GetVolumeInformationW(mount.value, None, 0, None, None, None, kind, len(kind)):
        raise ctypes.WinError(ctypes.get_last_error())
    return kind.value


def check(path):
    st = path.lstat()
    if getattr(st, "st_file_attributes", 0) & REPARSE:
        raise ValueError("reparse refused")
    return st


def root_path(root):
    root = Path(root).absolute()
    if not root.name.startswith("qryptpath-r8-ntfs-fixture-"):
        raise ValueError("not a test root")
    for p in (root, *root.parents):
        if not stat.S_ISDIR(check(p).st_mode):
            raise ValueError("not a directory")
    if not stat.S_ISREG(check(root / ".lab-only").st_mode) or (root / ".lab-only").read_bytes() != MARKER:
        raise ValueError("not a marked test root")
    return root


def bounded_read(path, maximum=4096):
    st = check(path)
    if not stat.S_ISREG(st.st_mode) or st.st_size > maximum:
        raise ValueError("unexpected file")
    return path.read_bytes()


def flush_new(path, value):
    with path.open("xb") as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())


def atomic_write(root, name, value):
    path = root / name
    temp = root / (name + ".pending")
    # A residual staged name is ambiguous, never silently recycled.
    flush_new(temp, wire(value))
    if not MOVE(str(temp), str(path), 0x1 | 0x8):
        raise ctypes.WinError(ctypes.get_last_error())


@contextmanager
def lock(root):
    root = root_path(root)
    if not stat.S_ISREG(check(root / "gate.lock").st_mode):
        raise ValueError("invalid lock")
    with (root / "gate.lock").open("r+b") as f:
        if not stat.S_ISREG(check(root / "gate.lock").st_mode):
            raise ValueError("invalid lock")
        f.seek(0)
        try:
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as ex:
            raise RuntimeError("application gate busy") from ex
        try:
            yield root
        finally:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)


def verified_slot(root, label):
    if label not in SLOTS:
        raise ValueError("unknown slot")
    rank, pin = SLOTS[label]
    base = root / "apps" / label
    check(base.parent)
    check(base)
    if rank < FLOOR or {p.name for p in base.iterdir()} != {"manifest.json", "probe.py"}:
        raise ValueError("unexpected slot files")
    raw = bounded_read(base / "manifest.json")
    manifest = json.loads(raw)
    if digest(raw) != pin or manifest != {"rank": rank, "schema": SCHEMA, "probe.py": digest(bounded_read(base / "probe.py"))}:
        raise ValueError("unverified slot")
    return base / "probe.py"


def read_head(root):
    head = json.loads(bounded_read(root / "head.json"))
    if (type(head) is not dict or set(head) != {"epoch", "slot"} or
            type(head["epoch"]) is not int or not 0 < head["epoch"] < (1 << 31) or
            type(head["slot"]) is not str or head["slot"] not in SLOTS):
        raise ValueError("invalid application head")
    return head


def preflight(root):
    # An interruption inside a write/move is not automatically treated as committed.
    if any(os.path.lexists(root / p) for p in ("head.json.pending", "intent.json.pending")):
        raise RuntimeError("indeterminate replacement; block launches and inspect")


def launch(root):
    with lock(root) as root:
        preflight(root)
        if os.path.lexists(root / "intent.json"):
            raise RuntimeError("pending transition; recover before launch")
        path = verified_slot(root, read_head(root)["slot"])
        return subprocess.check_output([sys.executable, "-I", "-B", str(path)], text=True, timeout=8).strip()


def switch(root, action, target, crash=None):
    with lock(root) as root:
        preflight(root)
        if os.path.lexists(root / "intent.json"):
            raise RuntimeError("pending transition")
        current = read_head(root)
        verified_slot(root, current["slot"])
        verified_slot(root, target)
        delta = SLOTS[target][0] - SLOTS[current["slot"]][0]
        if not (action == "upgrade" and delta > 0 or action == "rollback" and delta < 0):
            raise ValueError("invalid version direction")
        next_head = {"epoch": current["epoch"] + 1, "slot": target}
        atomic_write(root, "intent.json", {"before": current, "after": next_head})
        if crash == "before":
            os._exit(91)
        if crash == "during":
            flush_new(root / "head.json.pending", wire(next_head))
            os._exit(93)
        atomic_write(root, "head.json", next_head)
        if crash == "after":
            os._exit(92)
        (root / "intent.json").unlink()
        return next_head


def recover(root):
    with lock(root) as root:
        preflight(root)
        intent_path = root / "intent.json"
        if not os.path.lexists(intent_path):
            verified_slot(root, read_head(root)["slot"])
            return "clean"
        intent = json.loads(bounded_read(intent_path))
        head = read_head(root)
        try:
            before, after = intent["before"], intent["after"]
            valid = (wire(intent) == wire({"before": before, "after": after}) and
                     set(before) == set(after) == {"epoch", "slot"} and
                     type(before["epoch"]) is type(after["epoch"]) is int and
                     0 < before["epoch"] < after["epoch"] < (1 << 31) and
                     after["epoch"] == before["epoch"] + 1 and before["slot"] != after["slot"] and
                     before["slot"] in SLOTS and after["slot"] in SLOTS)
        except (KeyError, TypeError):
            valid = False
        if not valid or head not in (before, after):
            raise RuntimeError("indeterminate transition; preserve intent")
        verified_slot(root, head["slot"])
        intent_path.unlink()
        return "committed" if head == after else "aborted"
