"""Export a reviewed, per-user Windows logon task; never register or run it."""
import argparse
import ctypes
import os
import re
import stat
import subprocess
import sys
from pathlib import Path,PureWindowsPath
from xml.etree import ElementTree as ET
from .core import integer
from .offline_inventory_supervisor import ordinary,private_directory,verify_windows_private_acl,load_windows_secret
from .offline_collection import parse_manifest,MAX_MANIFEST
from .offline_planner import read_selected_file
from .offline_periodic_collection import MIN_INTERVAL,MAX_INTERVAL
from .msp_report_publish import publish_report

NS="http://schemas.microsoft.com/windows/2004/02/mit/task"
ACCOUNT=re.compile(r"S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}")

def local_path(value):
    s=str(value)
    p=PureWindowsPath(s)
    if (not p.is_absolute() or not re.fullmatch(r"[A-Za-z]:",p.drive)
            or any(ord(c)<32 or c in '"%<>|?*' for c in s)
            or any(x in (".","..") or ":" in x for x in p.parts[1:])):
        raise ValueError("absolute local Windows path required")
    return p

def task_xml(*,sid,python,working_directory,manifest,history,witness,secret,interval_seconds,authorized=False,frozen=False):
    if authorized is not True:raise PermissionError("explicit task authorization required")
    if not isinstance(sid,str) or not ACCOUNT.fullmatch(sid):raise ValueError("local/domain user SID required")
    interval_seconds=integer(interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
    python,working_directory,manifest,history,witness,secret=map(local_path,(python,working_directory,manifest,history,witness,secret))
    if type(frozen) is not bool:raise ValueError("invalid executable mode")
    if python.name.lower()!=("qryptpath.exe" if frozen else "python.exe"):
        raise ValueError("explicit QryptPath or Python executable required")
    if history==witness or history in witness.parents or witness in history.parents:
        raise ValueError("history and witness must be disjoint")
    if manifest==secret or any(p==d or d in p.parents for p in (manifest,secret,python,working_directory) for d in (history,witness)):
        raise ValueError("inputs must remain outside history and witness")
    prefix=["--inventory-supervisor"] if frozen else ["-E","-s","-B","-m","qryptpath.offline_inventory_supervisor"]
    arguments=subprocess.list2cmdline(prefix+[str(manifest),
        "--authorized","--system-lock","--require-private-windows-acl","--windows-secret-file",str(secret),
        "--history-directory",str(history),"--anchor-directory",str(witness),"--interval-seconds",str(interval_seconds)])
    root=ET.Element("Task",{"xmlns":NS,"version":"1.2"})
    def node(parent,tag,text=None,**attrs):
        element=ET.SubElement(parent,tag,attrs)
        if text is not None:element.text=text
        return element
    info=node(root,"RegistrationInfo")
    node(info,"Description","QryptPath authorized cryptographic inventory; review before registration.")
    trigger=node(node(root,"Triggers"),"LogonTrigger")
    node(trigger,"Enabled","true")
    node(trigger,"UserId",sid)
    principal=node(node(root,"Principals"),"Principal",id="InventoryUser")
    node(principal,"UserId",sid)
    node(principal,"LogonType","InteractiveToken")
    node(principal,"RunLevel","LeastPrivilege")
    settings=node(root,"Settings")
    for key,value in (("MultipleInstancesPolicy","IgnoreNew"),("DisallowStartIfOnBatteries","false"),
                      ("StopIfGoingOnBatteries","false"),("AllowHardTerminate","true"),
                      ("StartWhenAvailable","false"),("RunOnlyIfNetworkAvailable","false"),
                      ("Enabled","true"),("Hidden","false"),("ExecutionTimeLimit","PT0S")):
        node(settings,key,value)
    action=node(node(root,"Actions",Context="InventoryUser"),"Exec")
    node(action,"Command",str(python))
    node(action,"Arguments",arguments)
    node(action,"WorkingDirectory",str(working_directory))
    return ET.tostring(root,encoding="utf-16",xml_declaration=True)

def current_sid():
    if os.name!="nt":raise OSError("Windows required")
    buf=ctypes.create_unicode_buffer(32768)
    get_system=ctypes.WinDLL("kernel32",use_last_error=True).GetSystemDirectoryW
    get_system.argtypes=[ctypes.c_wchar_p,ctypes.c_uint]
    get_system.restype=ctypes.c_uint
    if not 0<get_system(buf,len(buf))<len(buf):raise OSError("Windows system directory unavailable")
    result=subprocess.run([str(Path(buf.value)/"whoami.exe"),"/user","/fo","csv","/nh"],
                          stdin=subprocess.DEVNULL,capture_output=True,timeout=15,check=True)
    matches=re.findall(rb"S-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+",result.stdout)
    if len(matches)!=1:raise PermissionError("current local/domain account SID unavailable")
    return matches[0].decode("ascii")

def export_logon_task(manifest,history,witness_directory,secret,interval_seconds,output,*,authorized=False):
    """Validate private paths and export a reviewed definition, without registering."""
    manifest,history,witness_directory,secret,output=map(Path,(manifest,history,witness_directory,secret,output))
    if not authorized or os.name!="nt":raise PermissionError("authorized Windows account required")
    if output.suffix.lower()!=".xml":raise ValueError("new XML file required")
    for item in (manifest,secret,secret.parent,output.parent,history,witness_directory):
        verify_windows_private_acl(item)
    raw=read_selected_file(manifest,limit=MAX_MANIFEST);parse_manifest(raw)
    # Verify that the current account actually owns a usable DPAPI credential.
    password=load_windows_secret(secret,raw,authorized=True)
    password=None
    root=private_directory(history).resolve(strict=True)
    witness=private_directory(witness_directory).resolve(strict=True)
    output=output.parent.resolve(strict=True)/output.name
    if any(d==output or d in output.parents for d in (root,witness)):
        raise ValueError("task definition must be outside inventory storage")
    executable=Path(sys.executable).resolve(strict=True)
    frozen=bool(getattr(sys,"frozen",False))
    working=executable.parent if frozen else Path(__file__).resolve(strict=True).parent.parent
    ordinary(executable,stat.S_ISREG)
    data=task_xml(sid=current_sid(),python=executable,working_directory=working,
                  manifest=manifest.resolve(strict=True),history=root,witness=witness,
                  secret=secret.resolve(strict=True),interval_seconds=interval_seconds,authorized=True,frozen=frozen)
    publish_report(output,data)
    return output

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("--history-directory",type=Path,required=True)
    p.add_argument("--anchor-directory",type=Path,required=True)
    p.add_argument("--windows-secret-file",type=Path,required=True)
    p.add_argument("--interval-seconds",type=int,required=True)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--authorized",action="store_true")
    a=p.parse_args(argv)
    try:
        export_logon_task(a.manifest,a.history_directory,a.anchor_directory,a.windows_secret_file,
                          a.interval_seconds,a.output,authorized=a.authorized)
        print("Task XML exported; no task registered or started.")
        return 0
    except (OSError,ValueError,TypeError,subprocess.SubprocessError):
        print("Task export refused; review account, scope and private paths.",file=sys.stderr)
        return 2

if __name__=="__main__":raise SystemExit(main())
