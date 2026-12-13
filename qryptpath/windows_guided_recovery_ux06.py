"""Application-provisioned same-account recovery only. Portable recovery is not offered."""
from dataclasses import dataclass

from .quality_windows_index_05 import WindowsEncryptedQualityIndex
from .windows_recovery_ux05 import _NAMES, _authorize, _inventory, _path, _pragma_integer, backup, restore

# Tk and the opened SQLCipher connection share a thread. Limit this lab UX
# without changing the existing native backup engine's independent limits.
_GUI_MAX_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True, repr=False, kw_only=True)
class WindowsRecoveryRuntime:
    """Fixed targets and existing, securely provisioned same-user DPAPI envelopes.

    The trusted host is responsible for preserving its envelopes. This frame
    neither creates/export keys nor learns another organization's keys.
    """
    backup_name: str
    backup_wrapped_key: bytes
    restore_name: str
    restore_wrapped_key: bytes
    source_name: str | None = None
    source_wrapped_key: bytes | None = None

    def __post_init__(self):
        for optional, name, wrapped in ((False, self.backup_name, self.backup_wrapped_key),
                                        (False, self.restore_name, self.restore_wrapped_key),
                                        (True, self.source_name, self.source_wrapped_key)):
            if optional and name is None and wrapped is None:
                continue
            if type(name) is not str or not _NAMES.fullmatch(name):
                raise ValueError("invalid recovery target")
            if type(wrapped) is not bytes or not 1 <= len(wrapped) <= 65536:
                raise ValueError("DPAPI envelope required")
        if self.backup_name.casefold() == self.restore_name.casefold():
            raise ValueError("recovery output targets must differ")
        if self.source_name is not None:
            if self.source_name.casefold() == self.restore_name.casefold():
                raise ValueError("recovery input cannot be replaced")
            if (self.source_name.casefold() == self.backup_name.casefold() and
                    self.source_wrapped_key != self.backup_wrapped_key):
                raise ValueError("conflicting envelopes for fixed backup target")


def _bounded(index):
    db = index.db
    page = _pragma_integer(db.execute("PRAGMA main.page_size").fetchone())
    count = _pragma_integer(db.execute("PRAGMA main.page_count").fetchone())
    if not 0 < page * count <= _GUI_MAX_BYTES:
        raise ValueError("guided recovery exceeds small-candidate limits")


def recover(review, grant, runtime, operation, *, from_session=False, consent=False):
    """Run one explicitly approved operation, never replacing or activating an index."""
    if type(runtime) is not WindowsRecoveryRuntime or type(from_session) is not bool:
        raise PermissionError("trusted Windows recovery capability required")
    _authorize(review, grant, consent)
    _path(review, runtime.backup_name)
    _path(review, runtime.restore_name)
    if operation == "backup":
        _bounded(review.index)
        result = backup(review, grant, runtime.backup_name,
                        wrapped_key=runtime.backup_wrapped_key, consent=True)
    elif operation in ("verify", "restore"):
        name = runtime.backup_name if from_session else runtime.source_name
        envelope = runtime.backup_wrapped_key if from_session else runtime.source_wrapped_key
        if name is None:
            raise PermissionError("an approved recovery source is required")
        source = _path(review, name)
        with WindowsEncryptedQualityIndex(source, grant.tenant, wrapped_key=envelope,
                                          authorized=True) as check:
            _bounded(check)
            check.verify_integrity()
            _inventory(check.db)
            review._check(grant)
        if operation == "restore":
            result = restore(review, grant, name, runtime.restore_name, source_wrapped_key=envelope,
                             wrapped_key=runtime.restore_wrapped_key, consent=True)
        else:
            result = {"index_switched": False}
    else:
        raise ValueError("unknown guided recovery action")
    _authorize(review, grant, True)
    if result.get("index_switched") is not False:
        raise RuntimeError("unexpected recovery result")
    return True
