"""Bounded, read-only platform capability observations for Inventory R7.

No private keys, SSH config, local certificates, endpoints or network queries.
Host capabilities or configured priority do not establish actual negotiation,
endpoint exposure, vulnerability, private key use, or PQ compatibility.
"""
import ctypes
from importlib import metadata
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import threading

SCHEMA = "qryptpath-local-crypto-observations-r7"
TOKEN = re.compile(r"[A-Za-z0-9][-A-Za-z0-9_+./@]{0,127}", re.ASCII)
TLS = re.compile(r"TLS_[-A-Za-z0-9_]{1,119}", re.ASCII)
VER = re.compile(r"[0-9][0-9A-Za-z_.+!-]{0,63}", re.ASCII)
LIBS = ("cryptography", "cffi", "pycparser")
SSH_QUERIES = {"ciphers": "cipher", "macs": "mac", "key_exchange": "kex",
               "key_types": "key", "signatures": "sig"}
MAX_STDIO = 16384

def _list(lines, pattern):
    values = list(lines)
    if not 1 <= len(values) <= 256 or any(not pattern.fullmatch(v) for v in values):
        raise ValueError("unsupported capability data")
    if len(set(values)) != len(values):
        raise ValueError("duplicate capabilities")
    return values

def _win_system():
    from ctypes import wintypes as w
    get = ctypes.WinDLL("kernel32", use_last_error=True).GetSystemDirectoryW
    get.argtypes = [w.LPWSTR, w.UINT]
    get.restype = w.UINT
    buf = ctypes.create_unicode_buffer(32768)
    if not 0 < get(buf, len(buf)) < len(buf):
        raise OSError("system directory unavailable")
    directory = Path(buf.value)
    if not directory.is_absolute() or not directory.is_dir():
        raise OSError("invalid system directory")
    return directory

def _run(exe, *args):
    """Read at most MAX_STDIO from a known, read-only command; bounded wait."""
    kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
    with subprocess.Popen([str(exe), *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          **kw) as p:
        result = []
        def read():
            try:
                result.append(p.stdout.read(MAX_STDIO + 1))
            except OSError:
                pass
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        reader.join(2.0)
        if reader.is_alive() or not result or len(result[0]) > MAX_STDIO:
            p.kill()
            p.wait(timeout=1)
            reader.join(1)
            raise ValueError("nonconforming tool output")
        try:
            rc = p.wait(timeout=1)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait(timeout=1)
            raise
        if rc:
            raise OSError("capability command failed")
        return result[0].decode("ascii", errors="strict").strip()

def _ssh(system):
    exe = system / "OpenSSH" / "ssh.exe"
    if not exe.is_file():
        return {"state": "not_installed"}
    for p in (exe.parent, exe):
        if getattr(p.lstat(), "st_file_attributes", 0) & 0x400:
            raise OSError("unexpected redirected OpenSSH")
    build = _run(exe, "-F", "none", "-V")
    match = re.match(r"OpenSSH(?:_for_Windows)?_([0-9][0-9A-Za-z.]{0,31})(?:,|\s|$)", build, re.ASCII)
    if not match:
        raise ValueError("unexpected OpenSSH version")
    caps = {kind: _list(_run(exe, "-F", "none", "-Q", key).splitlines(), TOKEN)
            for kind, key in SSH_QUERIES.items()}
    return {"state": "observed", "source": "windows_openssh_capabilities",
            "version": match.group(1), "capabilities": caps}

def _schannel(system):
    """Enumerate ordered local Schannel context via Windows CNG, not a TLS probe."""
    from ctypes import wintypes as w
    class Functions(ctypes.Structure):
        _fields_ = [("count", w.ULONG), ("entries", ctypes.POINTER(ctypes.c_void_p))]
    native = ctypes.WinDLL(str(system / "bcrypt.dll"), use_last_error=True)
    enum = native.BCryptEnumContextFunctions
    enum.argtypes = [w.ULONG, w.LPCWSTR, w.ULONG, ctypes.POINTER(w.ULONG),
                     ctypes.POINTER(ctypes.POINTER(Functions))]
    enum.restype = w.LONG
    release = native.BCryptFreeBuffer
    release.argtypes = [ctypes.c_void_p]
    release.restype = None
    n = w.ULONG()
    raw = ctypes.POINTER(Functions)()
    # CRYPT_LOCAL and NCRYPT_SCHANNEL_INTERFACE; documented SSL context.
    status = enum(1, "SSL", 0x00010002, ctypes.byref(n), ctypes.byref(raw))
    try:
        if status < 0 or not raw or not ctypes.sizeof(Functions) <= n.value <= 65536:
            raise OSError("Schannel context unavailable")
        head = raw.contents
        start, end = ctypes.addressof(head), ctypes.addressof(head) + n.value
        entries = ctypes.cast(head.entries, ctypes.c_void_p).value
        if not 1 <= head.count <= 256 or not entries or not (
                start <= entries <= end - head.count * ctypes.sizeof(ctypes.c_void_p)):
            raise ValueError("Schannel buffer range")
        values = []
        for i in range(head.count):
            ptr = head.entries[i]
            if not ptr or not start <= ptr <= end - 2 or ptr % 2:
                raise ValueError("Schannel item range")
            # Windows wchar_t is UTF-16; never dereference outside the inspected buffer.
            rawname = ctypes.string_at(ptr, min(256, end - ptr) & ~1)
            name, separator, _ = rawname.decode("utf-16-le").partition("\x00")
            if not separator:
                raise ValueError("unterminated Schannel suite")
            values.append(name)
        return {"state": "observed", "source": "windows_cng_schannel_priority",
                "cipher_suites": _list(values, TLS)}
    finally:
        if raw:
            release(raw)

def _openssl_version(value):
    m = re.match(r"OpenSSL ([0-9][0-9A-Za-z.+-]{0,31})(?:\s|$)", value, re.ASCII)
    return m.group(1) if m else None

def _openssl():
    runtime = _openssl_version(ssl.OPENSSL_VERSION)
    backend_version = None
    try:
        from cryptography.hazmat.backends.openssl.backend import backend
        backend_version = _openssl_version(backend.openssl_version_text())
    except ImportError:
        pass
    return {"state": "observed" if runtime or backend_version else "unavailable",
            "python_tls": runtime, "crypto_backend": backend_version}

def _libraries():
    observed = {}
    for name in LIBS:
        try:
            v = metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
        if VER.fullmatch(v):
            observed[name] = v
    return {"state": "observed" if observed else "unavailable", "packages": observed}

def collect_local(*, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit authorization required")
    pending = {"state": "not_supported"}
    out = {"schema": SCHEMA, "ssh": pending.copy(), "schannel": pending.copy(),
           "openssl": _openssl(), "libraries": _libraries()}
    if sys.platform == "win32":
        for label, read in (("ssh", _ssh), ("schannel", _schannel)):
            try:
                out[label] = read(_win_system())
            except (OSError, ValueError, subprocess.SubprocessError):
                out[label] = {"state": "unavailable"}
    return out
