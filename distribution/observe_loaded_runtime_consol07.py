"""Record an explicit native module subset, without dumping private host paths."""
import ctypes as c
from ctypes import wintypes as w
from hashlib import file_digest
import json
import os
from pathlib import Path
import sys

if os.name != "nt" or os.environ.get("GITHUB_ACTIONS") != "true":
    raise SystemExit("Windows hosted lab only")

from qryptpath.main import runtime_dependencies
from qryptpath.quality_windows_index_05 import loaded_sqlcipher_extension
tk = runtime_dependencies()
root = tk.Tk()
root.withdraw()
try:
    patchlevel = root.tk.call("info", "patchlevel")
finally:
    root.destroy()
k = c.WinDLL("kernel32",use_last_error=True)
k.GetModuleHandleW.argtypes = (w.LPCWSTR,)
k.GetModuleHandleW.restype = w.HMODULE
k.GetModuleFileNameW.argtypes = (w.HMODULE, w.LPWSTR, w.DWORD)
k.GetModuleFileNameW.restype = w.DWORD
runtime = Path(sys.executable).resolve().parent
system = Path(os.environ["SystemRoot"],"System32").resolve()
rows=[]
for name in ("python312.dll","_tkinter.pyd","tcl86t.dll","tk86t.dll","vcruntime140.dll",
             "vcruntime140_1.dll","msvcp140.dll","ucrtbase.dll","libcrypto-3.dll","libssl-3.dll"):
    h=k.GetModuleHandleW(name)
    if not h:
        rows.append({"module":name,"location":"not_observed_by_name"})
        continue
    buf=c.create_unicode_buffer(32768)
    n=k.GetModuleFileNameW(h,buf,len(buf))
    if not 0<n<len(buf):
        raise RuntimeError("module location unavailable")
    p=Path(buf.value).resolve()
    place="payload" if p.is_relative_to(runtime.parent) else "windows-system" if p.is_relative_to(system) else "external"
    with p.open("rb") as f:
        rows.append({"module":name,"location":place,"sha256":file_digest(f,"sha256").hexdigest()})
print("C07_MODULES "+json.dumps({"python":sys.version.split()[0],"tk":patchlevel,
                                 "sqlcipher":loaded_sqlcipher_extension(),
                                 "named_subset":rows},separators=(",",":")))
