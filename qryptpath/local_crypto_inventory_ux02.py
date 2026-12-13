"""Private, bounded, one-shot local Windows crypto metadata summary.

This is not a vulnerability scan, certificate path validation, usage tracing,
or a statement that a locally present component is actively used.
"""
from collections import Counter
import ctypes
import os
from pathlib import Path
import re
import subprocess
import sys

STORES = (("current_user_ca", "CurrentUser", "CA"),
          ("local_machine_root", "LocalMachine", "Root"))
EXTENDED_SCOPES = (
    ("application", "windows_installed_apps"),
    ("loaded_library", "qryptpath_process_modules"),
    ("configuration", "windows_runtime_configuration"),
)
STAGES = {"certificate": "certificates", "library": "libraries",
          "application": "applications", "loaded_library": "loaded_libraries",
          "configuration": "configuration"}
UNINSTALL_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
FIPS_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy"
UNINSTALL_COUNT_LIMIT = 16384
STATUSES = ("observed", "unknown", "missing", "unsupported", "refused")
LIBRARIES = frozenset(("bcrypt.dll", "ncrypt.dll", "crypt32.dll", "cryptbase.dll",
                       "bcryptprimitives.dll", "schannel.dll", "rsaenh.dll"))
SAFE_ALGORITHMS = frozenset(("RSA", "RSA-PSS", "EC", "Ed25519", "Ed448",
                             "RSA-SHA256", "RSA-SHA384", "RSA-SHA512", "ECDSA-SHA256",
                             "ECDSA-SHA384", "ECDSA-SHA512", "ML-DSA-44", "ML-DSA-65",
                             "ML-DSA-87"))


class InventoryCancelled(Exception):
    """The caller cancelled; no partial result should be displayed."""


def _windows_supported():
    return sys.platform == "win32" and os.name == "nt"


def _fixed_windows_root():
    # The existing collector uses SystemRoot to choose PowerShell. Do not
    # allow an overridden environment value to select a different executable.
    from ctypes import wintypes
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    root = kernel.GetWindowsDirectoryW
    root.argtypes = [wintypes.LPWSTR, wintypes.UINT]
    root.restype = wintypes.UINT
    buffer = ctypes.create_unicode_buffer(32768)
    size = root(buffer, len(buffer))
    env = os.environ.get("SystemRoot", "")
    if not 0 < size < len(buffer) or not env:
        raise OSError("native collector path unavailable")
    expected, supplied = Path(buffer.value), Path(env)
    if not supplied.is_absolute() or expected != supplied:
        raise PermissionError("system collector path refused")


def _native_certs(location, store):
    from .offline_pki import collect
    _fixed_windows_root()
    return collect(location, store, authorized=True)


def _native_libraries():
    from .offline_crypto_components import windows_system_inventory
    return windows_system_inventory(authorized=True)


def _cert_rows(snapshot, location, store, scope):
    from .cert_evidence import classify_oid

    if (snapshot.get("schema"), snapshot.get("location"), snapshot.get("store")) != (
            "qryptpath-windows-pki-1", location, store):
        raise ValueError("certificate source mismatch")
    rows = snapshot.get("rows")
    if type(rows) is not list or len(rows) > 4096 or snapshot.get("total") != len(rows):
        raise ValueError("invalid certificate count")
    grouped = Counter()
    for source in rows:
        key = classify_oid(source["public_key_oid"], "public-key")["algorithm"]
        sig = classify_oid(source["signature_oid"], "certificate-signature")["algorithm"]
        key = key if key in SAFE_ALGORITHMS else None
        sig = sig if sig in SAFE_ALGORITHMS else None
        label = (key or "?") + " / " + (sig or "?")
        grouped[(label, "observed" if key and sig else "unknown")] += 1
    result = [dict(kind="certificate", scope=scope, label=label, status=status, count=count)
              for (label, status), count in sorted(grouped.items())]
    return result, len(rows)


def _library_rows(snapshot, scope):
    if snapshot.get("schema") != "qryptpath-crypto-components-1":
        raise ValueError("library source mismatch")
    rows = snapshot.get("rows")
    if type(rows) is not list or len(rows) > len(LIBRARIES) or snapshot.get("total") != len(rows):
        raise ValueError("invalid library count")
    versions = {}
    for row in rows:
        name, version = row["name"], row["version"]
        if (row.get("source") != "windows-system-file" or row.get("architecture") != "unknown"
                or name not in LIBRARIES or name in versions or type(version) is not str
                or not re.fullmatch(r"[0-9]{1,5}(?:\.[0-9]{1,5}){3}", version, re.ASCII)):
            raise ValueError("invalid system library observation")
        versions[name] = version
    result = [dict(kind="library", scope=scope, label=name, version=versions.get(name),
                   status="observed" if name in versions else "missing", count=1)
              for name in sorted(LIBRARIES)]
    return result, len(versions)


def _native_app_counts():
    """Read aggregate registry key counts; never enumerate or read entries."""
    import winreg

    result = {}
    # One registry view per hive: the running process's normal view. Some
    # providers share or redirect WoW64 views; do not sum ambiguous aliases.
    for label, hive in (("machine_uninstall_entries", winreg.HKEY_LOCAL_MACHINE),
                        ("user_uninstall_entries", winreg.HKEY_CURRENT_USER)):
        try:
            with winreg.OpenKey(hive, UNINSTALL_KEY, 0, winreg.KEY_QUERY_VALUE) as key:
                count = winreg.QueryInfoKey(key)[0]
            if type(count) is not int or not 0 <= count <= UNINSTALL_COUNT_LIMIT:
                result[label] = ("unknown", None)
            else:
                result[label] = ("observed", count)
        except FileNotFoundError:
            result[label] = ("unknown", None)
        except OSError:
            result[label] = ("refused", None)
    return result


def _native_loaded_libraries():
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_module = kernel.GetModuleHandleW
    get_module.argtypes = [wintypes.LPCWSTR]
    get_module.restype = wintypes.HMODULE
    result = {}
    # This API probes this process only. Do not load the candidate libraries,
    # return handles/PIDs, or infer version, origin or actual usage.
    for name in sorted(LIBRARIES):
        ctypes.set_last_error(0)
        if get_module(name):
            result[name] = "observed"
        elif ctypes.get_last_error() == 126:  # ERROR_MOD_NOT_FOUND
            result[name] = "missing"
        else:
            result[name] = "unknown"
    return result


def _native_fips_policy():
    import winreg

    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, FIPS_KEY, 0, winreg.KEY_QUERY_VALUE) as key:
            value, kind = winreg.QueryValueEx(key, "Enabled")
    except FileNotFoundError:
        return None
    if kind == winreg.REG_DWORD and type(value) is int and value in (0, 1):
        return "enabled" if value else "disabled"
    return None


def _extended_rows(kind, scope):
    if kind == "application":
        values = _native_app_counts()
        labels = {"machine_uninstall_entries", "user_uninstall_entries"}
        if type(values) is not dict or set(values) != labels:
            raise ValueError("invalid application counters")
        rows = []
        for label, (status, count) in sorted(values.items()):
            if status == "observed":
                if type(count) is not int or not 0 <= count <= UNINSTALL_COUNT_LIMIT:
                    raise ValueError("invalid application count")
            elif status in ("unknown", "refused") and count is None:
                count = 1  # failed source check, not an application
            else:
                raise ValueError("invalid application status")
            rows.append(dict(kind=kind, scope=scope, label=label, status=status, count=count))
        return rows, sum(row["count"] for row in rows if row["status"] == "observed")
    if kind == "loaded_library":
        values = _native_loaded_libraries()
        if type(values) is not dict or set(values) != LIBRARIES or any(
                status not in ("observed", "missing", "unknown") for status in values.values()):
            raise ValueError("invalid process module counters")
        rows = [dict(kind=kind, scope=scope, label=name, status=status, count=1)
                for name, status in sorted(values.items())]
        return rows, sum(row["status"] == "observed" for row in rows)
    if kind == "configuration":
        value = _native_fips_policy()
        if value not in ("enabled", "disabled", None):
            raise ValueError("invalid Windows policy result")
        return [dict(kind=kind, scope=scope, label="windows_fips_policy",
                     status="unknown" if value is None else "observed", count=1,
                     value=value)], int(value is not None)
    raise ValueError("invalid extended source")


def collect_local(*, cancel, progress, authorized=False, extended=False):
    """Return a bounded, sanitized Windows inventory without identifiers.

    An explicit GUI action must pass authorized=True. Cancellation is checked
    between sources, not by interrupting the existing 25-second-bound native
    store readers. No files, diagnostics from the OS, or raw certificate
    identifiers are written or returned. UX03 explicitly opts in to the
    additional fixed sources; existing UX02 consent does not cover them.
    """
    if authorized is not True:
        raise PermissionError("explicit read-only authorization required")
    if type(extended) is not bool:
        raise TypeError("extended scope must be a boolean")
    if not callable(progress) or not callable(getattr(cancel, "is_set", None)):
        raise TypeError("cancel event and progress callback required")

    def guard():
        if cancel.is_set():
            raise InventoryCancelled()

    def signal(stage):
        guard()
        progress(stage)
        guard()

    def failed(kind, scope, status):
        summary[status] += 1
        coverage.append(dict(kind=kind, scope=scope, status=status, count=None))

    actions = [("certificate", scope, loc, store) for scope, loc, store in STORES]
    actions.append(("library", "windows_system_files", None, None))
    if extended:
        actions.extend((kind, scope, None, None) for kind, scope in EXTENDED_SCOPES)
    observations, coverage = [], []
    summary = {s: 0 for s in STATUSES}
    guard()
    platform_supported = _windows_supported()
    prior_stage = None
    for kind, scope, location, store in actions:
        stage = STAGES[kind]
        if stage != prior_stage:
            signal(stage)
            prior_stage = stage
        guard()
        if not platform_supported:
            failed(kind, scope, "unsupported")
            continue
        try:
            if kind == "certificate":
                rows, count = _cert_rows(_native_certs(location, store), location, store, scope)
            elif kind == "library":
                rows, count = _library_rows(_native_libraries(), scope)
            else:
                rows, count = _extended_rows(kind, scope)
        except (TimeoutError, subprocess.TimeoutExpired, ImportError):
            failed(kind, scope, "unknown")
        except (OSError, ValueError, TypeError, KeyError, AttributeError, subprocess.SubprocessError):
            # Do not expose details or assume that an unsuccessful scope is empty.
            failed(kind, scope, "refused")
        else:
            observations.extend(rows)
            counts = Counter()
            for row in rows:
                counts[row["status"]] += row["count"]
                summary[row["status"]] += row["count"]
            # Partial data must not look like a completely readable scope.
            if counts["refused"]:
                state = "refused"
            elif counts["unknown"]:
                state = "unknown"
            else:
                state = "observed"
            # No known total for a fully unobservable scope. Zero is still a
            # meaningful result when at least one distinct selector succeeded.
            total = (count if kind in ("certificate", "library") or state == "observed"
                     or any(row["status"] == "observed" for row in rows) else None)
            coverage.append(dict(kind=kind, scope=scope, status=state, count=total))
        guard()
    signal("finish")
    return dict(schema="qryptpath-local-crypto-inventory-ux02", summary=summary,
                observations=observations, coverage=coverage,
                inventory_complete=False, active_usage_verified=False,
                certificate_trust_verified=False, vulnerabilities_verified=False,
                counts_are_source_occurrences=True)
