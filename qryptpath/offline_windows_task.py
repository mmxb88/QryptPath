"""Prepare or explicitly register a reviewed per-user Windows logon task."""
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

def prepare_logon_task(manifest,history,witness_directory,secret,interval_seconds,*,authorized=False):
    """Build a task definition only from validated local scope and credential."""
    manifest,history,witness_directory,secret=map(Path,(manifest,history,witness_directory,secret))
    if authorized is not True or os.name!="nt":raise PermissionError("authorized Windows account required")
    for item in (manifest,secret,secret.parent,history,witness_directory):
        verify_windows_private_acl(item)
    raw=read_selected_file(manifest,limit=MAX_MANIFEST);parse_manifest(raw)
    # Verify that the current account actually owns a usable DPAPI credential.
    password=load_windows_secret(secret,raw,authorized=True)
    password=None
    root=private_directory(history).resolve(strict=True)
    witness=private_directory(witness_directory).resolve(strict=True)
    executable=Path(sys.executable).resolve(strict=True)
    frozen=bool(getattr(sys,"frozen",False))
    working=executable.parent if frozen else Path(__file__).resolve(strict=True).parent.parent
    ordinary(executable,stat.S_ISREG)
    sid=current_sid()
    data=task_xml(sid=sid,python=executable,working_directory=working,
                  manifest=manifest.resolve(strict=True),history=root,witness=witness,
                  secret=secret.resolve(strict=True),interval_seconds=interval_seconds,authorized=True,frozen=frozen)
    return sid,data,root,witness

def export_logon_task(manifest,history,witness_directory,secret,interval_seconds,output,*,authorized=False):
    """Export only; never register a task."""
    if authorized is not True:raise PermissionError("explicit authorization required")
    output=Path(output)
    if output.suffix.lower()!=".xml":raise ValueError("new XML file required")
    verify_windows_private_acl(output.parent)
    _,data,root,witness=prepare_logon_task(manifest,history,witness_directory,secret,interval_seconds,authorized=True)
    output=output.parent.resolve(strict=True)/output.name
    if any(d==output or d in output.parents for d in (root,witness)):
        raise ValueError("task definition must be outside inventory storage")
    publish_report(output,data)
    return output

def _task_service_script(script,environment):
    """Use the native scheduler COM interface via the system PowerShell."""
    if os.name!="nt":raise OSError("Windows required")
    import base64
    buf=ctypes.create_unicode_buffer(32768)
    get_system=ctypes.WinDLL("kernel32",use_last_error=True).GetSystemDirectoryW
    get_system.argtypes=[ctypes.c_wchar_p,ctypes.c_uint];get_system.restype=ctypes.c_uint
    if not 0<get_system(buf,len(buf))<len(buf):raise OSError("Windows system directory unavailable")
    shell=Path(buf.value)/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    ordinary(shell,stat.S_ISREG)
    encoded=base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result=subprocess.run([str(shell),"-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                         env=dict(os.environ,**environment),stdin=subprocess.DEVNULL,
                         capture_output=True,timeout=30,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
    if result.returncode!=0:raise OSError(f"scheduler operation refused (code {result.returncode}); inspect Task Scheduler before retrying")
    return result.stdout

def register_logon_task(manifest,history,witness_directory,secret,interval_seconds,*,authorized=False):
    """Create a new task for this user and scope; never overwrite or start it now.

    An authorized task can run on subsequent logon. On timeout or an ambiguous
    response, inspect Task Scheduler; registration may already have occurred.
    """
    if authorized is not True:raise PermissionError("explicit registration authorization required")
    import base64
    sid,data,root,witness=prepare_logon_task(manifest,history,witness_directory,secret,interval_seconds,authorized=True)
    name=scoped_task_name(sid,manifest)
    script=r"""
$ErrorActionPreference='Stop'
try {
    $sid=$env:QRYPTPATH_TASK_SID
    if ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $sid) {exit 2}
    $service=New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder=$service.GetFolder('\')
    $xml=[System.Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($env:QRYPTPATH_TASK_XML))
    if ($xml.Length -gt 0 -and [int]$xml[0] -eq 65279) {$xml=$xml.Substring(1)}
    $definition=$service.NewTask(0)
    $definition.XmlText=$xml
    if ($definition.Principal.LogonType -ne 3 -or $definition.Principal.RunLevel -ne 0 -or
        $definition.Triggers.Count -ne 1 -or $definition.Triggers.Item(1).Type -ne 9 -or
        $definition.Actions.Count -ne 1 -or $definition.Actions.Item(1).Type -ne 0) {exit 3}
    # TASK_CREATE only, no update, no password, no immediate Run call.
    $task=$folder.RegisterTaskDefinition($env:QRYPTPATH_TASK_NAME,$definition,2,$sid,$null,3,$null)
    if ($task.Name -cne $env:QRYPTPATH_TASK_NAME) {exit 4}
    [Console]::WriteLine('QRYPTPATH_TASK_CREATED')
    exit 0
} catch {exit 5}
"""
    result=_task_service_script(script,dict(QRYPTPATH_TASK_SID=sid,QRYPTPATH_TASK_NAME=name,
                        QRYPTPATH_TASK_XML=base64.b64encode(data).decode("ascii")))
    if result.strip()!=b"QRYPTPATH_TASK_CREATED":
        raise OSError("ambiguous registration result; inspect Task Scheduler")
    return name

def scoped_task_name(sid,manifest):
    import hashlib
    if not isinstance(sid,str) or not ACCOUNT.fullmatch(sid):
        raise ValueError("local/domain user SID required")
    scope=str(Path(manifest).resolve(strict=True)).casefold()
    return "QryptPath-Inventory-"+hashlib.sha256((sid+"\0"+scope).encode("utf-8")).hexdigest()[:32]

def manage_logon_task(manifest,*,operation="status",authorized=False):
    """Inspect or disable the exact current-account task, never delete data.

    Disabling prevents future scheduled starts; it deliberately does not kill
    a running inventory writer. Use Task Scheduler to stop a running task,
    accepting that an interrupted cycle may require manual integrity review.
    """
    if operation not in ("status","disable"):raise ValueError("unsupported task operation")
    if authorized is not True:raise PermissionError("explicit task management authorization required")
    if os.name!="nt":raise OSError("Windows required")
    manifest=Path(manifest)
    ordinary(manifest,stat.S_ISREG)
    sid=current_sid()
    name=scoped_task_name(sid,manifest)
    executable=Path(sys.executable).resolve(strict=True)
    frozen=bool(getattr(sys,"frozen",False))
    working=executable.parent if frozen else Path(__file__).resolve(strict=True).parent.parent
    # Verify the exact command prefix and scope, without opening DPAPI or
    # requiring an intact collection manifest to revoke scheduled starts.
    prefix=["--inventory-supervisor"] if frozen else ["-E","-s","-B","-m","qryptpath.offline_inventory_supervisor"]
    arguments=subprocess.list2cmdline(prefix+[str(manifest.resolve(strict=True))])
    script=r"""
$ErrorActionPreference='Stop'
function Resolve-TaskSid([string]$value) {
    if ([string]::IsNullOrWhiteSpace($value)) {throw 'missing account'}
    if ($value -match '^S-1-[0-9-]+
    $sid=$env:QRYPTPATH_TASK_SID
    if ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $sid) {exit 2}
    $service=New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder=$service.GetFolder('\')
    $matches=@($folder.GetTasks(1) | Where-Object {$_.Name -ceq $env:QRYPTPATH_TASK_NAME})
    if ($matches.Count -eq 0) {
        [Console]::WriteLine('ABSENT')
        exit 0
    }
    if ($matches.Count -ne 1) {exit 3}
    $t=$matches[0]
    $d=$t.Definition
    if ($d.RegistrationInfo.Description -cne 'QryptPath authorized cryptographic inventory; review before registration.' -or
        (Resolve-TaskSid $d.Principal.UserId) -cne $sid -or $d.Principal.LogonType -ne 3 -or $d.Principal.RunLevel -ne 0 -or
        $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Type -ne 0 -or
        $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 9 -or (Resolve-TaskSid $d.Triggers.Item(1).UserId) -cne $sid) {exit 4}
    $a=$d.Actions.Item(1)
    if ($a.Path -ine $env:QRYPTPATH_TASK_EXE -or $a.WorkingDirectory -ine $env:QRYPTPATH_TASK_WORKDIR -or
        -not $a.Arguments.StartsWith($env:QRYPTPATH_TASK_PREFIX+' ',[StringComparison]::OrdinalIgnoreCase)) {exit 5}
    if ($env:QRYPTPATH_TASK_OPERATION -ceq 'disable') {
        $t.Enabled=$false
        $t=$folder.GetTask($env:QRYPTPATH_TASK_NAME)
        if ($t.Enabled) {exit 6}
    }
    $running=$t.GetInstances(0).Count
    [Console]::WriteLine(('{0},{1},{2}' -f [int]$t.Enabled,[int]$t.State,[int]$running))
    exit 0
} catch {exit 7}
"""
    result=_task_service_script(script,dict(QRYPTPATH_TASK_SID=sid,QRYPTPATH_TASK_NAME=name,
        QRYPTPATH_TASK_EXE=str(executable),QRYPTPATH_TASK_WORKDIR=str(working),
        QRYPTPATH_TASK_PREFIX=arguments,QRYPTPATH_TASK_OPERATION=operation)).strip()
    if result==b"ABSENT":return dict(name=name,exists=False,enabled=False,state=None,running_instances=0)
    match=re.fullmatch(rb"([01]),([0-4]),([0-9]{1,6})",result)
    if not match:raise OSError("ambiguous scheduler response")
    return dict(name=name,exists=True,enabled=match[1]==b"1",state=int(match[2]),running_instances=int(match[3]))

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
) {
        return ([System.Security.Principal.SecurityIdentifier]::new($value)).Value
    }
    return ([System.Security.Principal.NTAccount]::new($value)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}
try {
    $sid=$env:QRYPTPATH_TASK_SID
    if ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value -cne $sid) {exit 2}
    $service=New-Object -ComObject 'Schedule.Service'
    $service.Connect()
    $folder=$service.GetFolder('\')
    $matches=@($folder.GetTasks(1) | Where-Object {$_.Name -ceq $env:QRYPTPATH_TASK_NAME})
    if ($matches.Count -eq 0) {
        [Console]::WriteLine('ABSENT')
        exit 0
    }
    if ($matches.Count -ne 1) {exit 3}
    $t=$matches[0]
    $d=$t.Definition
    if ($d.RegistrationInfo.Description -cne 'QryptPath authorized cryptographic inventory; review before registration.' -or
        $d.Principal.UserId -ine $sid -or $d.Principal.LogonType -ne 3 -or $d.Principal.RunLevel -ne 0 -or
        $d.Actions.Count -ne 1 -or $d.Actions.Item(1).Type -ne 0 -or
        $d.Triggers.Count -ne 1 -or $d.Triggers.Item(1).Type -ne 9 -or $d.Triggers.Item(1).UserId -ine $sid) {exit 4}
    $a=$d.Actions.Item(1)
    if ($a.Path -ine $env:QRYPTPATH_TASK_EXE -or $a.WorkingDirectory -ine $env:QRYPTPATH_TASK_WORKDIR -or
        -not $a.Arguments.StartsWith($env:QRYPTPATH_TASK_PREFIX+' ',[StringComparison]::OrdinalIgnoreCase)) {exit 5}
    if ($env:QRYPTPATH_TASK_OPERATION -ceq 'disable') {
        $t.Enabled=$false
        $t=$folder.GetTask($env:QRYPTPATH_TASK_NAME)
        if ($t.Enabled) {exit 6}
    }
    $running=$t.GetInstances(0).Count
    [Console]::WriteLine(('{0},{1},{2}' -f [int]$t.Enabled,[int]$t.State,[int]$running))
    exit 0
} catch {exit 7}
"""
    result=_task_service_script(script,dict(QRYPTPATH_TASK_SID=sid,QRYPTPATH_TASK_NAME=name,
        QRYPTPATH_TASK_EXE=str(executable),QRYPTPATH_TASK_WORKDIR=str(working),
        QRYPTPATH_TASK_PREFIX=arguments,QRYPTPATH_TASK_OPERATION=operation)).strip()
    if result==b"ABSENT":return dict(name=name,exists=False,enabled=False,state=None,running_instances=0)
    match=re.fullmatch(rb"([01]),([0-4]),([0-9]{1,6})",result)
    if not match:raise OSError("ambiguous scheduler response")
    return dict(name=name,exists=True,enabled=match[1]==b"1",state=int(match[2]),running_instances=int(match[3]))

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
