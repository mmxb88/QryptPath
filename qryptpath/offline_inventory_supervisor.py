"""Foreground recurring inventory supervisor for a dedicated private directory.

Single writer, bounded history, authenticated scope-bound resume. The trusted
directory and credential provider are external prerequisites. No remote
execution, OS service installation, automatic deletion or rollback guarantee.
"""
import argparse
import hashlib
import os
import re
import signal
import stat
import sys
import threading
import time
from pathlib import Path
from .core import integer
from .offline_collection import parse_manifest,MAX_MANIFEST
from .offline_collection_checkpoint import load_checkpoint
from .offline_register_crypto import open_register,MAX_ENVELOPE
from .offline_observation_register import encode
from .offline_periodic_collection import run,read_supervisor_secret,MIN_INTERVAL,MAX_INTERVAL
from .offline_planner import read_selected_file
from .msp_report_publish import publish_report

MAX_HISTORY=10000
LOCK=".supervisor-lock"
STOP_REQUEST=".supervisor-stop"
PATTERN=re.compile(r"cycle-([0-9]{6})")
WITNESS_PATTERN=re.compile(r"head-([0-9]{6})\.sha256")
ANCHOR_PATTERN=re.compile(r"[0-9]{6}:[0-9a-f]{64}")

def ordinary(path,mode):
    s=path.lstat()
    if getattr(s,"st_file_attributes",0)&0x400 or not mode(s.st_mode):
        raise ValueError("ordinary local path required")
    return s

def history(root,*,committed_through=None):
    if committed_through is not None:integer(committed_through,0,MAX_HISTORY)
    entries={}
    pending=False
    for p in root.iterdir():
        if p.name==LOCK:continue
        if p.name==STOP_REQUEST:
            if ordinary(p,stat.S_ISREG).st_size!=0:raise ValueError("invalid stop request; operator review required")
            continue
        m=PATTERN.fullmatch(p.name)
        if not m:raise ValueError("unexpected history entry")
        n=int(m[1])
        if not 1<=n<=MAX_HISTORY:raise ValueError("history bound")
        ordinary(p,stat.S_ISDIR)
        if committed_through is not None and n>committed_through:
            if n!=committed_through+1 or pending:raise ValueError("unexpected uncommitted cycle")
            pending=True
            continue
        if {x.name for x in p.iterdir()}!={"snapshot-0001.qpr","checkpoint-0001.qpc"}:
            raise ValueError("incomplete cycle; operator review required")
        for name in ("snapshot-0001.qpr","checkpoint-0001.qpc"):
            s=ordinary(p/name,stat.S_ISREG)
            if not 1<=s.st_size<=6_000_000:raise ValueError("history file size")
        entries[n]=p
    expected=len(entries) if committed_through is None else committed_through
    if set(entries)!=set(range(1,expected+1)):
        raise ValueError("history gap; operator review required")
    return entries

def verify_cycle(directory,raw,password):
    """Authenticate both artifacts and compare canonical register contents.

    This checks pair consistency, not freshness of a consistently restored pair.
    """
    tenant=parse_manifest(raw)["tenant"]
    checkpoint=snapshot=None
    try:
        checkpoint,_=load_checkpoint(directory/"checkpoint-0001.qpc",raw,password,authorized=True)
        snapshot=open_register(read_selected_file(directory/"snapshot-0001.qpr",limit=MAX_ENVELOPE),
                               tenant,password,authorized=True)
        if checkpoint.serialize()!=snapshot.serialize():
            raise ValueError("checkpoint and snapshot mismatch; operator review required")
    finally:
        if checkpoint is not None:checkpoint.clear()
        if snapshot is not None:snapshot.clear()

def head_anchor(sequence,directory=None):
    """Fingerprint the exact encrypted head, for independent trusted retention."""
    integer(sequence,0,MAX_HISTORY)
    if (sequence==0)!=(directory is None):
        raise ValueError("invalid head anchor inputs")
    digest=hashlib.sha256(b"qryptpath-supervisor-head-v1\x00"+sequence.to_bytes(4,"big"))
    if directory is not None:
        for name in ("snapshot-0001.qpr","checkpoint-0001.qpc"):
            digest.update(hashlib.sha256(read_selected_file(directory/name,limit=6_000_000)).digest())
    return f"{sequence:06d}:{digest.hexdigest()}"

def private_directory(path):
    path=Path(path).absolute()
    s=ordinary(path,stat.S_ISDIR)
    if os.name=="posix" and (s.st_uid!=os.geteuid() or s.st_mode&0o077):
        raise PermissionError("private owner-only directory required")
    return path

def _windows_acl_script(path,script):
    if os.name!="nt":raise OSError("Windows ACL verification required")
    import ctypes as c
    import subprocess
    import base64
    path=Path(path).absolute()
    ordinary(path,lambda mode:stat.S_ISREG(mode) or stat.S_ISDIR(mode))
    buf=c.create_unicode_buffer(32768)
    kernel=c.WinDLL("kernel32",use_last_error=True)
    get_system=kernel.GetSystemDirectoryW
    get_system.argtypes=[c.c_wchar_p,c.c_uint];get_system.restype=c.c_uint
    count=get_system(buf,len(buf))
    if not 0<count<len(buf):raise OSError("Windows system directory unavailable")
    executable=Path(buf.value)/"WindowsPowerShell"/"v1.0"/"powershell.exe"
    env=dict(os.environ,QRYPTPATH_ACL_TARGET=str(path))
    encoded=base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result=subprocess.run([str(executable),"-NoLogo","-NoProfile","-NonInteractive","-EncodedCommand",encoded],
                          env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,timeout=20)
    if result.returncode!=0:raise PermissionError(f"Windows private ACL policy refused (code {result.returncode})")


def verify_windows_private_acl(path):
    """Inspect the native NTFS DACL; no PowerShell dependency for verification.

    All ACEs must be explicit, ordinary allow entries for the current user,
    SYSTEM or Administrators. Parent-path trust and effective access are
    outside this preflight's guarantees.
    """
    if os.name!="nt":raise OSError("Windows ACL verification required")
    import ctypes as c
    from ctypes import wintypes as w
    path=Path(path).absolute()
    ordinary(path,lambda mode:stat.S_ISREG(mode) or stat.S_ISDIR(mode))
    adv=c.WinDLL("advapi32",use_last_error=True)
    kernel=c.WinDLL("kernel32",use_last_error=True)
    P=c.c_void_p
    PP=c.POINTER(P)
    def bind(dll,name,args,result):
        f=getattr(dll,name);f.argtypes=args;f.restype=result
        return f
    def require(ok,code):
        if not ok:raise PermissionError(f"Windows private ACL policy refused ({code})")
    get_process=bind(kernel,"GetCurrentProcess",[],w.HANDLE)
    close=bind(kernel,"CloseHandle",[w.HANDLE],w.BOOL)
    free=bind(kernel,"LocalFree",[P],P)
    open_token=bind(adv,"OpenProcessToken",[w.HANDLE,w.DWORD,c.POINTER(w.HANDLE)],w.BOOL)
    token_info=bind(adv,"GetTokenInformation",[w.HANDLE,c.c_int,P,w.DWORD,c.POINTER(w.DWORD)],w.BOOL)
    named=bind(adv,"GetNamedSecurityInfoW",[w.LPWSTR,c.c_int,w.DWORD,PP,PP,PP,PP,PP],w.DWORD)
    control=bind(adv,"GetSecurityDescriptorControl",[P,c.POINTER(w.WORD),c.POINTER(w.DWORD)],w.BOOL)
    valid_acl=bind(adv,"IsValidAcl",[P],w.BOOL)
    valid_sid=bind(adv,"IsValidSid",[P],w.BOOL)
    equal=bind(adv,"EqualSid",[P,P],w.BOOL)
    wellknown=bind(adv,"IsWellKnownSid",[P,c.c_int],w.BOOL)
    ace_at=bind(adv,"GetAce",[P,w.DWORD,PP],w.BOOL)
    token=w.HANDLE();owner=P();dacl=P();descriptor=P()
    try:
        require(open_token(get_process(),8,c.byref(token)),"token")
        length=w.DWORD()
        token_info(token,1,None,0,c.byref(length))
        require(0<length.value<=65536,"token size")
        data=c.create_string_buffer(length.value)
        require(token_info(token,1,data,length.value,c.byref(length)),"token user")
        user=c.cast(data,PP)[0]
        require(user and valid_sid(user),"user SID")
        status=named(str(path),1,5,c.byref(owner),None,c.byref(dacl),None,c.byref(descriptor))
        require(status==0 and descriptor.value,"security descriptor")
        require(owner.value and valid_sid(owner) and equal(owner,user),"owner")
        flags=w.WORD();revision=w.DWORD()
        require(control(descriptor,c.byref(flags),c.byref(revision)),"descriptor control")
        require(flags.value&0x1000,"inherited DACL")
        require(flags.value&0x0004 and dacl.value and valid_acl(dacl),"missing or invalid DACL")
        # ACL header: revision, reserved, size, ACE count, reserved.
        count=int.from_bytes(c.string_at(dacl.value+4,2),"little")
        require(count>0,"empty DACL")
        has_user=False
        for index in range(count):
            ace=P()
            require(ace_at(dacl,index,c.byref(ace)) and ace.value,"ACE")
            header=c.string_at(ace,8)
            size=int.from_bytes(header[2:4],"little")
            require(header[0]==0 and not header[1]&0x10 and size>=16,"nonordinary or inherited ACE")
            sid=ace.value+8
            subauth=c.string_at(sid+1,1)[0]
            require(8+4*subauth<=size-8 and valid_sid(sid),"ACE SID")
            current=bool(equal(sid,user))
            require(current or wellknown(sid,22) or wellknown(sid,26),"unexpected principal")
            if current and int.from_bytes(header[4:8],"little") and not header[1]&8:
                has_user=True
        require(has_user,"no explicit user access")
    finally:
        if descriptor.value:free(descriptor)
        if token.value:close(token)

def protect_windows_secret_acl(path):
    """Restrict a newly provisioned encrypted secret to the current user."""
    path=Path(path).absolute()
    ordinary(path,stat.S_ISREG)
    script=r"""
$ErrorActionPreference='Stop'
try {
    $p=$env:QRYPTPATH_ACL_TARGET
    $sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[System.Security.AccessControl.FileSecurity]::new()
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true,$false)
    $rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow')
    $acl.AddAccessRule($rule)
    [System.IO.File]::SetAccessControl($p,$acl)
    exit 0
} catch {exit 2}
"""
    _windows_acl_script(path,script)
    verify_windows_private_acl(path)

SECRET_MAGIC=b"QPSD\x01"
SECRET_LIMIT=65536

def _windows_dpapi(data,entropy,*,protect):
    """Current-user DPAPI, noninteractive; never machine-wide protection."""
    if os.name!="nt":raise OSError("Windows DPAPI required")
    import ctypes as c
    from ctypes import wintypes as w
    class Blob(c.Structure):
        _fields_=[("cbData",w.DWORD),("pbData",c.POINTER(c.c_ubyte))]
    src=(c.c_ubyte*len(data)).from_buffer_copy(data)
    extra=(c.c_ubyte*len(entropy)).from_buffer_copy(entropy)
    incoming=Blob(len(data),src);binding=Blob(len(entropy),extra);out=Blob()
    api=c.WinDLL("crypt32",use_last_error=True)
    kernel=c.WinDLL("kernel32",use_last_error=True)
    kernel.LocalFree.argtypes=[c.c_void_p];kernel.LocalFree.restype=c.c_void_p
    fn=api.CryptProtectData if protect else api.CryptUnprotectData
    fn.argtypes=[c.POINTER(Blob),c.c_wchar_p if protect else c.c_void_p,
                 c.POINTER(Blob),c.c_void_p,c.c_void_p,w.DWORD,c.POINTER(Blob)]
    fn.restype=w.BOOL
    try:
        if not fn(c.byref(incoming),None,c.byref(binding),None,None,1,c.byref(out)):
            raise PermissionError("Windows DPAPI operation refused")
        if not out.pbData or not 1<=out.cbData<=SECRET_LIMIT:
            raise ValueError("invalid DPAPI result")
        return c.string_at(out.pbData,out.cbData)
    finally:
        c.memset(src,0,len(data))
        if out.pbData:
            if not protect:c.memset(out.pbData,0,out.cbData)
            kernel.LocalFree(c.cast(out.pbData,c.c_void_p))

def _secret_entropy(raw):
    from .offline_collection_checkpoint import scope
    _,digest=scope(raw)
    return b"qryptpath-supervisor-dpapi-v1:"+digest.encode("ascii")

def _password_bytes(password):
    if type(password) is not str or not 16<=len(password)<=1024:
        raise ValueError("invalid passphrase")
    data=password.encode("utf-8")
    if len(data)>4096 or any(x in data for x in (b"\x00",b"\r",b"\n")):
        raise ValueError("invalid passphrase")
    return data

def provision_windows_secret(path,raw,password,*,authorized=False):
    """Create a new encrypted file; caller must provide private Windows ACLs."""
    if authorized is not True:raise PermissionError("explicit secret provisioning required")
    path=Path(path).absolute()
    private_directory(path.parent)
    entropy=_secret_entropy(raw)
    data=_password_bytes(password)
    payload=_windows_dpapi(SECRET_MAGIC+entropy+data,entropy,protect=True)
    if len(payload)+len(SECRET_MAGIC)>SECRET_LIMIT:raise ValueError("secret size limit")
    publish_report(path,SECRET_MAGIC+payload)

def create_windows_inventory_workspace(workspace,raw,password,*,authorized=False):
    """Create a new local private workspace; never collect or register a task.

    The selected parent must be trusted by the operator. No existing path is
    reused or overwritten. On failure, leave partial files for manual review.
    """
    if authorized is not True:raise PermissionError("explicit setup authorization required")
    if os.name!="nt":raise OSError("Windows DPAPI required")
    parse_manifest(raw)
    _password_bytes(password)
    workspace=Path(workspace).absolute()
    private_directory(workspace.parent)
    if workspace.name in ("",".","..") or ".." in workspace.parts:
        raise ValueError("new workspace path required")
    if str(workspace).startswith(("//",chr(92)*2)):
        raise ValueError("local workspace required")
    def create_private_directory(path):
        path.mkdir(exist_ok=False)
        script=r"""
$ErrorActionPreference='Stop'
try {
    $p=$env:QRYPTPATH_ACL_TARGET
    $sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl=[System.Security.AccessControl.DirectorySecurity]::new()
    $acl.SetOwner($sid)
    $acl.SetAccessRuleProtection($true,$false)
    $rule=[System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
    $acl.AddAccessRule($rule)
    [System.IO.Directory]::SetAccessControl($p,$acl)
    exit 0
} catch {exit 2}
"""
        _windows_acl_script(path,script)
        verify_windows_private_acl(path)
    create_private_directory(workspace)
    history=workspace/"history"
    witness=workspace/"witness"
    create_private_directory(history)
    create_private_directory(witness)
    manifest=workspace/"manifest.json"
    secret=workspace/"inventory.qps"
    publish_report(manifest,raw)
    protect_windows_secret_acl(manifest)
    provision_windows_secret(secret,raw,password,authorized=True)
    protect_windows_secret_acl(secret)
    if load_windows_secret(secret,raw,authorized=True)!=password:
        raise ValueError("credential verification failed")
    return dict(manifest=str(manifest),history=str(history),witness=str(witness),secret=str(secret),
                collection_started=False,scheduler_modified=False)

def load_windows_secret(path,raw,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit secret use required")
    path=Path(path).absolute()
    private_directory(path.parent)
    entropy=_secret_entropy(raw)
    blob=read_selected_file(path,limit=SECRET_LIMIT)
    if not blob.startswith(SECRET_MAGIC) or len(blob)<=len(SECRET_MAGIC):
        raise ValueError("invalid Windows secret file")
    data=_windows_dpapi(blob[len(SECRET_MAGIC):],entropy,protect=False)
    prefix=SECRET_MAGIC+entropy
    if not data.startswith(prefix):raise ValueError("secret scope mismatch")
    password=data[len(prefix):].decode("utf-8")
    _password_bytes(password)
    return password

def witness_head(directory):
    """Read the latest receipt in an externally trusted, append-only directory.

    Local filesystem permissions alone do not prevent a privileged rollback.
    """
    entries={}
    for path in directory.iterdir():
        if path.name==LOCK:continue
        match=WITNESS_PATTERN.fullmatch(path.name)
        if not match:raise ValueError("unexpected witness entry")
        n=integer(int(match[1]),1,MAX_HISTORY)
        ordinary(path,stat.S_ISREG)
        entries[n]=path
    if set(entries)!=set(range(1,len(entries)+1)):
        raise ValueError("witness gap; operator review required")
    if not entries:return head_anchor(0)
    n=len(entries)
    value=read_selected_file(entries[n],limit=72).decode("ascii")
    if not ANCHOR_PATTERN.fullmatch(value) or int(value[:6])!=n:
        raise ValueError("invalid witness receipt")
    return value

from contextlib import contextmanager,ExitStack

@contextmanager
def supervisor_lock(root,*,system_lock=False):
    """Exclusive writer lock. System mode leaves an empty lock file in place.

    OS locks are released at process exit; never unlink a live lock file.
    A legacy lock directory is refused, not automatically migrated. Requires
    a trusted local filesystem and directory, not hostile same-user writers.
    """
    path=root/LOCK
    if not system_lock:
        path.mkdir(mode=0o700,exist_ok=False)
        try:yield
        finally:path.rmdir()
        return
    flags=os.O_RDWR|getattr(os,"O_BINARY",0)|getattr(os,"O_NOFOLLOW",0)|getattr(os,"O_NONBLOCK",0)
    try:
        fd=os.open(path,flags|os.O_CREAT|os.O_EXCL,0o600)
    except FileExistsError:
        ordinary(path,stat.S_ISREG)
        fd=os.open(path,flags)
    try:
        opened=os.fstat(fd)
        current=ordinary(path,stat.S_ISREG)
        if (not stat.S_ISREG(opened.st_mode) or opened.st_size!=0 or current.st_size!=0
                or opened.st_nlink!=1 or current.st_nlink!=1):
            raise ValueError("invalid system lock file")
        if os.name=="posix":
            if (opened.st_dev,opened.st_ino)!=(current.st_dev,current.st_ino) or opened.st_uid!=os.geteuid() or opened.st_mode&0o077:
                raise PermissionError("private stable lock file required")
            import fcntl
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        elif os.name=="nt":
            import msvcrt
            os.lseek(fd,0,os.SEEK_SET)
            msvcrt.locking(fd,msvcrt.LK_NBLCK,1)
        else:raise OSError("unsupported system locking platform")
        # Closing the descriptor releases the lock, including on process death.
        yield
    finally:os.close(fd)

def stop_requested(root):
    """Persistent stop request. Invalid entries fail closed."""
    try:s=ordinary(Path(root)/STOP_REQUEST,stat.S_ISREG)
    except FileNotFoundError:return False
    if s.st_size!=0:raise ValueError("invalid stop request; operator review required")
    return True

def request_supervisor_stop(root,*,authorized=False):
    """Create a persistent private stop marker; never remove or overwrite it."""
    if authorized is not True:raise PermissionError("explicit stop authorization required")
    root=private_directory(root)
    if os.name=="nt":verify_windows_private_acl(root)
    elif os.name!="posix":raise OSError("private directory policy unavailable")
    marker=root/STOP_REQUEST
    try:
        fd=os.open(marker,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_NOFOLLOW",0),0o600)
    except FileExistsError:
        if not stop_requested(root):raise ValueError("stop request changed; operator review required")
    else:
        try:os.fsync(fd)
        finally:os.close(fd)
    return marker

def clear_windows_supervisor_stop(manifest,root,witness,secret,*,authorized=False):
    """Clear a valid stop marker only after authenticating scope and history.

    Does not start a process or enable any Windows scheduled task. Both
    writer locks must be free. A trusted private local workspace is required.
    """
    if authorized is not True:raise PermissionError("explicit resume authorization required")
    if os.name!="nt":raise OSError("Windows DPAPI required")
    manifest,root,witness,secret=map(Path,(manifest,root,witness,secret))
    for item in (manifest,root,witness,secret.parent,secret):
        verify_windows_private_acl(item)
    root=private_directory(root).resolve(strict=True)
    witness=private_directory(witness).resolve(strict=True)
    if root==witness or root in witness.parents or witness in root.parents:
        raise ValueError("history and witness directories must be disjoint")
    for item in (manifest,secret):
        item=item.resolve(strict=True)
        if any(d==item or d in item.parents for d in (root,witness)):
            raise ValueError("keep scope and credentials outside inventory storage")
    raw=read_selected_file(manifest,limit=MAX_MANIFEST)
    parse_manifest(raw)
    password=load_windows_secret(secret,raw,authorized=True)
    try:
        with ExitStack() as locks:
            locks.enter_context(supervisor_lock(root,system_lock=True))
            locks.enter_context(supervisor_lock(witness,system_lock=True))
            if not stop_requested(root):
                raise ValueError("no persistent stop request")
            marker=root/STOP_REQUEST
            if ordinary(marker,stat.S_ISREG).st_nlink!=1:
                raise ValueError("invalid stop marker link count")
            entries=history(root)
            n=len(entries)
            if n>=MAX_HISTORY:raise ValueError("history capacity reached")
            head=head_anchor(n,entries[n] if n else None)
            if witness_head(witness)!=head:
                raise ValueError("history differs from witness; operator review required")
            if n:verify_cycle(entries[n],raw,password)
            if not stop_requested(root):raise ValueError("stop marker changed")
            marker.unlink()
            return dict(sequence=n,head_anchor=head,stop_request_cleared=True,
                        collection_started=False,scheduler_modified=False)
    finally:password=None

def inspect_windows_inventory(manifest,root,witness,secret,*,authorized=False,allow_active=False):
    """Read aggregate monitoring data from authenticated committed cycles.

    Default mode requires both writer locks to be free. Opt-in active mode
    reads only cycles committed by the separate witness, ignoring at most one
    unfinished next cycle. It refuses a moving witness or changed artifacts.
    Requires a trusted workspace and cooperating append-only writer; no claim
    of protection against malicious same-user changes or privileged rollback.
    """
    if authorized is not True:raise PermissionError("explicit review authorization required")
    if type(allow_active) is not bool:raise ValueError("invalid active monitoring mode")
    if os.name!="nt":raise OSError("Windows DPAPI required")
    from .offline_periodic_collection import compare
    from .offline_inventory_alerts import alert_summary
    manifest,root,witness,secret=map(Path,(manifest,root,witness,secret))
    for item in (manifest,root,witness,secret.parent,secret):
        verify_windows_private_acl(item)
    root=private_directory(root).resolve(strict=True)
    witness=private_directory(witness).resolve(strict=True)
    if root==witness or root in witness.parents or witness in root.parents:
        raise ValueError("history and witness directories must be disjoint")
    for item in (manifest,secret):
        item=item.resolve(strict=True)
        if any(d==item or d in item.parents for d in (root,witness)):
            raise ValueError("keep scope and credentials outside inventory storage")
    raw=read_selected_file(manifest,limit=MAX_MANIFEST)
    parse_manifest(raw)
    password=load_windows_secret(secret,raw,authorized=True)
    current=previous=None
    try:
        with ExitStack() as locks:
            if allow_active:
                head=witness_head(witness)
                n=int(head[:6])
                entries=history(root,committed_through=n)
                if head_anchor(n,entries[n] if n else None)!=head:
                    raise ValueError("committed history differs from witness")
            else:
                locks.enter_context(supervisor_lock(root,system_lock=True))
                locks.enter_context(supervisor_lock(witness,system_lock=True))
                entries=history(root)
                n=len(entries)
                head=head_anchor(n,entries[n] if n else None)
            if witness_head(witness)!=head:
                raise ValueError("history differs from witness; operator review required")
            result=dict(sequence=n,head_anchor=head,stop_requested=stop_requested(root),
                        latest_cycle_authenticated=False,comparison_authenticated=False,
                        collected_at=None,sources=0,observations=0,changes=None,alerts=None,
                        collection_started=False,rollback_protection=False,migration_authorized=False)
            if not n:
                if witness_head(witness)!=head:raise ValueError("witness advanced; retry monitoring")
                return result
            verified={}
            for index in range(max(1,n-1),n+1):
                actual=head_anchor(index,entries[index])
                expected=read_selected_file(witness/f"head-{index:06d}.sha256",limit=72).decode("ascii")
                if actual!=expected:raise ValueError("cycle differs from witness")
                verify_cycle(entries[index],raw,password)
                verified[index]=actual
            current,as_of=load_checkpoint(entries[n]/"checkpoint-0001.qpc",raw,password,authorized=True)
            previous_as_of=None
            if n>1:
                previous,previous_as_of=load_checkpoint(entries[n-1]/"checkpoint-0001.qpc",raw,password,authorized=True)
            snap=current.snapshot()
            result.update(latest_cycle_authenticated=True,comparison_authenticated=n>1,
                          collected_at=as_of.isoformat(),sources=snap["sources"],observations=len(snap["rows"]),
                          changes=compare(previous,current) if previous is not None else None,
                          alerts=alert_summary(current,as_of,previous=previous,previous_as_of=previous_as_of))
            for index,anchor in verified.items():
                if head_anchor(index,entries[index])!=anchor or read_selected_file(witness/f"head-{index:06d}.sha256",limit=72).decode("ascii")!=anchor:
                    raise ValueError("cycle changed during monitoring")
            if witness_head(witness)!=head:raise ValueError("witness advanced; retry monitoring")
            return result
    finally:
        if current is not None:current.clear()
        if previous is not None:previous.clear()
        password=None

def wait_for_stop(stop,root,interval_seconds):
    deadline=time.monotonic()+interval_seconds
    while not stop.is_set():
        if stop_requested(root):return True
        remaining=deadline-time.monotonic()
        if remaining<=0:return False
        if stop.wait(min(1.0,remaining)):return True
    return True

def supervise(raw,root,password,*,interval_seconds,max_cycles=None,authorized=False,stop=None,expected_head=None,anchor_directory=None,system_lock=False):
    if authorized is not True:raise PermissionError("explicit supervisor authorization required")
    if type(system_lock) is not bool:raise ValueError("invalid lock mode")
    parse_manifest(raw)
    interval_seconds=integer(interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
    if max_cycles is not None:integer(max_cycles,1,MAX_HISTORY)
    if type(password) is not str or not 16<=len(password)<=1024 or len(password.encode("utf-8"))>4096:
        raise ValueError("invalid passphrase")
    if expected_head is not None and (type(expected_head) is not str or not ANCHOR_PATTERN.fullmatch(expected_head)):
        raise ValueError("invalid expected head anchor")
    root=private_directory(root)
    witness=None if anchor_directory is None else private_directory(anchor_directory)
    if witness is not None:
        a,b=root.resolve(strict=True),witness.resolve(strict=True)
        if a==b or a in b.parents or b in a.parents:
            raise ValueError("history and witness directories must be disjoint")
    if stop is None:stop=threading.Event()
    with ExitStack() as locks:
        locks.enter_context(supervisor_lock(root,system_lock=system_lock))
        if witness is not None:
            locks.enter_context(supervisor_lock(witness,system_lock=system_lock))
        entries=history(root)
        n=len(entries)
        previous=entries[n]/"checkpoint-0001.qpc" if n else None
        current_anchor=head_anchor(n,previous.parent if previous else None)
        if expected_head is not None and current_anchor!=expected_head:
            raise ValueError("history head differs from independent anchor; operator review required")
        if witness is not None and witness_head(witness)!=current_anchor:
            raise ValueError("history differs from witness; operator review required")
        completed=0
        while not stop.is_set() and not stop_requested(root) and (max_cycles is None or completed<max_cycles):
            if n>=MAX_HISTORY:raise ValueError("history capacity reached; no automatic deletion")
            if previous is not None:
                if head_anchor(n,previous.parent)!=current_anchor:
                    raise ValueError("history changed between cycles")
                verify_cycle(previous.parent,raw,password)
            if witness is not None and witness_head(witness)!=current_anchor:
                raise ValueError("witness changed between cycles")
            target=root/f"cycle-{n+1:06d}"
            with _closing_run(run(raw,target,password,cycles=1,interval_seconds=interval_seconds,
                                  authorized=True,checkpoint=True,resume_from=previous)) as one:
                receipt=next(one)
                if next(one,None) is not None:raise RuntimeError("unexpected extra cycle")
            n+=1;completed+=1
            previous=target/"checkpoint-0001.qpc"
            current_anchor=head_anchor(n,target)
            if witness is not None:
                verify_cycle(target,raw,password)
                publish_report(witness/f"head-{n:06d}.sha256",current_anchor.encode("ascii"))
            yield dict(receipt,sequence=n,head_anchor=current_anchor,
                       initial_head_anchor_matched=expected_head is not None,
                       witness_receipt_saved=witness is not None,rollback_protection=False)
            if max_cycles is not None and completed>=max_cycles:break
            if wait_for_stop(stop,root,interval_seconds):break

from contextlib import closing as _closing_run

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("manifest",type=Path)
    p.add_argument("--history-directory",type=Path)
    p.add_argument("--interval-seconds",type=int)
    p.add_argument("--max-cycles",type=int)
    p.add_argument("--anchor-directory",type=Path,help="dedicated independently retained witness directory")
    p.add_argument("--expected-head",help="independently retained latest head anchor; refuse mismatch")
    p.add_argument("--authorized",action="store_true")
    p.add_argument("--system-lock",action="store_true",help="use persistent OS lock files released on process exit")
    p.add_argument("--require-private-windows-acl",action="store_true",help="require strict private ACLs on selected input and output paths")
    secrets=p.add_mutually_exclusive_group(required=True)
    secrets.add_argument("--supervisor-secret-pipe",action="store_true")
    secrets.add_argument("--windows-secret-file",type=Path)
    secrets.add_argument("--provision-windows-secret",type=Path,
                         help="create a DPAPI secret from a trusted input pipe, then exit")
    a=p.parse_args(argv)
    stop=threading.Event()
    try:
        if not a.authorized:raise PermissionError("explicit scope authorization required")
        if a.require_private_windows_acl:verify_windows_private_acl(a.manifest)
        raw=read_selected_file(a.manifest,limit=MAX_MANIFEST)
        parse_manifest(raw)
        if a.provision_windows_secret is not None:
            if a.system_lock or any(x is not None for x in (a.history_directory,a.interval_seconds,a.max_cycles,a.anchor_directory,a.expected_head)):
                raise ValueError("provisioning must be separate from collection")
            if os.name!="nt":raise OSError("Windows DPAPI required")
            if a.require_private_windows_acl:verify_windows_private_acl(a.provision_windows_secret.parent)
            password=read_supervisor_secret(sys.stdin)
            try:
                provision_windows_secret(a.provision_windows_secret,raw,password,authorized=True)
                if a.require_private_windows_acl:protect_windows_secret_acl(a.provision_windows_secret)
            finally:password=None
            print(encode(dict(secret_provisioned=True,collection_started=False)).decode("ascii"),flush=True)
            return 0
        if a.history_directory is None or a.interval_seconds is None:
            raise ValueError("history directory and interval required")
        integer(a.interval_seconds,MIN_INTERVAL,MAX_INTERVAL)
        if a.max_cycles is not None:integer(a.max_cycles,1,MAX_HISTORY)
        if a.require_private_windows_acl:
            verify_windows_private_acl(a.history_directory)
            if a.anchor_directory is not None:verify_windows_private_acl(a.anchor_directory)
            if a.windows_secret_file is not None:
                verify_windows_private_acl(a.windows_secret_file.parent)
                verify_windows_private_acl(a.windows_secret_file)
        if a.windows_secret_file is not None:
            if a.anchor_directory is None:raise ValueError("unattended mode requires a separate witness directory")
            secret=a.windows_secret_file.resolve(strict=True)
            manifest=a.manifest.resolve(strict=True)
            for directory in (a.history_directory,a.anchor_directory):
                directory=private_directory(directory).resolve(strict=True)
                if directory in secret.parents or directory in manifest.parents:
                    raise ValueError("keep credentials and manifest outside history and witness directories")
            password=load_windows_secret(a.windows_secret_file,raw,authorized=True)
        else:
            password=read_supervisor_secret(sys.stdin)
        handlers={}
        try:
            for sig in (signal.SIGINT,signal.SIGTERM):
                handlers[sig]=signal.signal(sig,lambda *_:stop.set())
            for receipt in supervise(raw,a.history_directory,password,interval_seconds=a.interval_seconds,
                                     max_cycles=a.max_cycles,authorized=True,stop=stop,expected_head=a.expected_head,anchor_directory=a.anchor_directory,system_lock=a.system_lock):
                print(encode(receipt).decode("ascii"),flush=True)
        finally:
            password=None
            for sig,handler in handlers.items():signal.signal(sig,handler)
        return 0
    except (OSError,ValueError,TypeError,ImportError,RecursionError,EOFError,KeyboardInterrupt):
        print("Supervisor stopped or refused; review private history and authorization.",file=sys.stderr)
        return 2

if __name__=="__main__":raise SystemExit(main())
