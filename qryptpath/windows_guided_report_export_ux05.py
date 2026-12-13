"""Admin-confirmed offline HTML export to an existing owner-only NTFS directory.

A report is plaintext even on this private path. No trusted path is inferred
from user profile variables. The existing review backend provides the grant;
no privileged/same-user-isolation or secure erasure claim is made.
"""
from contextlib import ExitStack
from dataclasses import dataclass
import os
from pathlib import Path
import re
from secrets import token_hex

from .desktop_review_04 import Grant
from .guided_report_ux04 import render_report
from .desktop_windows_review_05 import WindowsRevocableReview
from .msp_report_publish import publish_report
from .quality_windows_index_05 import _local, _Native, _pin

NAME = re.compile(r"qryptpath-report-(fr|en)-[0-9a-f]{16}\.html", re.ASCII)
MAX_BYTES = 131_072


@dataclass(frozen=True, init=False, repr=False)
class GeneratedReport:
    """Immutable render result from the approved metadata renderer, not an upload."""
    data: bytes
    language: str
    technical: bool

    def __init__(self, inventory, *, language, technical=False):
        data = render_report(inventory, language=language, technical=technical)
        if not 1 <= len(data) <= MAX_BYTES:
            raise ValueError("report exceeds local distribution bound")
        object.__setattr__(self, "data", data)
        object.__setattr__(self, "language", language)
        object.__setattr__(self, "technical", technical)


def _admit(backend, grant):
    if (type(backend) is not WindowsRevocableReview or type(grant) is not Grant
            or grant.role != "admin" or backend.scope() != grant):
        raise PermissionError("authenticated administrator grant required")


def _destination(backend, grant, directory, stack):
    _admit(backend, grant)
    root = _local(directory)
    native = _Native()
    if native.owner != native.user:
        raise PermissionError("Windows process default token owner must be its user")
    _pin(native, stack, root, include_root=True)
    native.ntfs(root)
    if os.path.samefile(root, backend.index.path.parent):
        raise PermissionError("choose an independently protected report directory")
    _admit(backend, grant)
    return root, native


def prepare_report_path(backend, grant, directory, *, language):
    """Read-only preflight and target label; does not stage or create anything."""
    if language not in ("fr", "en"):
        raise ValueError("unsupported report language")
    with ExitStack() as stack:
        root, _ = _destination(backend, grant, directory, stack)
        return root / f"qryptpath-report-{language}-{token_hex(8)}.html"


def publish_private_html(backend, grant, directory, target, report, *, consent=False):
    """Write complete bytes only after explicit confirmation; never overwrites."""
    if consent is not True:
        raise PermissionError("explicit plaintext report export confirmation required")
    if (type(report) is not GeneratedReport or report.language not in ("fr", "en")
            or type(report.data) is not bytes or not 1 <= len(report.data) <= MAX_BYTES
            or not report.data.startswith(f'<!doctype html><html lang="{report.language}">'.encode("ascii"))):
        raise ValueError("bounded generated HTML expected")
    with ExitStack() as stack:
        root, native = _destination(backend, grant, directory, stack)
        path = _local(target)
        name = NAME.fullmatch(path.name)
        if path.parent != root or not name or name.group(1) != report.language:
            raise PermissionError("unexpected report destination")

        def checked_publication(staged):
            if staged.parent != root:
                raise PermissionError("report staging escaped protected directory")
            native.close(native.file(staged, directory=False))
            _admit(backend, grant)

        publish_report(path, report.data, before_publish=checked_publication)
        native.close(native.file(path, directory=False))
        _admit(backend, grant)
    return Path(target)
