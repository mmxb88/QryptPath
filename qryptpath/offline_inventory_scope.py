"""Bind inventory comparisons to local collection identity, not a caller boolean."""
import hashlib
import json
import os
import sys
from pathlib import Path

from .offline_certificate_diagnostics import inspect_bundle

WINDOWS_STORES = frozenset({"LocalMachine/Root", "LocalMachine/CA",
                            "CurrentUser/Root", "CurrentUser/CA"})


def _host():
    if sys.platform == "win32":
        import winreg
        from .offline_windows_task import current_sid
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                            access=winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
            value, kind = winreg.QueryValueEx(key, "MachineGuid")
        if kind != winreg.REG_SZ or not isinstance(value, str) or not 1 <= len(value) <= 128:
            raise ValueError("invalid Windows machine identity")
        return {"platform": "windows", "machine": value.lower(), "user": current_sid()}
    if sys.platform == "linux":
        import re
        with open("/etc/machine-id", "r", encoding="ascii") as f:
            value = f.read(128).strip()
        if re.fullmatch(r"[a-f0-9]{32}", value) is None or value == "0" * 32:
            raise ValueError("invalid Linux machine identity")
        wsl = "microsoft" in os.uname().release.casefold()
        return {"platform": "wsl" if wsl else "linux", "machine": value, "user": os.getuid()}
    raise ValueError("unsupported collection platform")


def _scope(kind, sources, configuration, key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError("protected local scope key required")
    from hmac import digest
    encoded = json.dumps({"version": 2, "host": _host(), "collector": kind,
                          "sources": sources, "configuration": configuration},
                         sort_keys=True, separators=(",", ":")).encode("utf-8")
    return digest(key, encoded, "sha256").hex()


def windows_store_scope(stores, *, key, provider_sha256, authorized=False):
    if authorized is not True:
        raise PermissionError("read-only authorization required")
    import re
    return_stores = sorted(stores)
    if sys.platform != "win32" or not return_stores or not set(return_stores) <= WINDOWS_STORES or len(set(return_stores)) != len(return_stores):
        raise ValueError("unsupported Windows certificate store scope")
    if not isinstance(provider_sha256, str) or re.fullmatch("[0-9a-f]{64}", provider_sha256) is None:
        raise ValueError("validated collector identity required")
    return _scope("windows-public-stores", return_stores,
                  {"metadata": "extended", "provider_sha256": provider_sha256}, key)


def scoped_bundle(path, *, key, authorized=False):
    if authorized is not True:
        raise PermissionError("read-only authorization required")
    p = Path(path).resolve(strict=True)
    if sys.platform == "win32" and (not p.drive or p.drive.startswith("\\\\")):
        raise ValueError("local Windows source required")
    scope_id = _scope("public-certificate-bundle", [os.path.normcase(str(p))],
                      {"metadata": "x509-diagnostics-v1", "read_only": True}, key)
    return {"scope_id": scope_id, "evidence": inspect_bundle(p, authorized=True)}


def compare_scoped(previous, current):
    import re
    from hmac import compare_digest
    from .offline_certificate_diagnostics import comparison
    scopes = [x.get("scope_id") for x in (previous, current)]
    if any(not isinstance(x, str) or re.fullmatch("[0-9a-f]{64}", x) is None for x in scopes):
        raise ValueError("missing inventory scope")
    if not compare_digest(*scopes):
        raise ValueError("inventory scope mismatch")
    return comparison(previous["evidence"], current["evidence"], same_scope=True)
