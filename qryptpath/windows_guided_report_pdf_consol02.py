"""Publish a generated offline PDF only inside the admitted Windows directory."""
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
import re
from secrets import token_hex

from .guided_report_pdf_consol02 import MAX_PDF, render_report_pdf
from .msp_report_publish import publish_report
from .windows_guided_report_export_ux05 import _admit, _destination, _local

_NAME = re.compile(r"qryptpath-report-(fr|en)-[0-9a-f]{16}\.pdf", re.ASCII)


@dataclass(frozen=True, init=False, repr=False)
class GeneratedPdfReport:
    data: bytes
    language: str
    technical: bool

    def __init__(self, inventory, *, language, technical=False):
        data = render_report_pdf(inventory, language=language, technical=technical)
        object.__setattr__(self, "data", data)
        object.__setattr__(self, "language", language)
        object.__setattr__(self, "technical", technical)


def prepare_pdf_path(backend, grant, directory, *, language):
    """Read-only destination preflight; no directory or report is created."""
    if language not in ("fr", "en"):
        raise ValueError("unsupported report language")
    with ExitStack() as stack:
        root, _ = _destination(backend, grant, directory, stack)
        return root / f"qryptpath-report-{language}-{token_hex(8)}.pdf"


def publish_private_pdf(backend, grant, directory, target, report, *, consent=False):
    """Publish only after explicit plaintext consent; never overwrite or share."""
    if consent is not True:
        raise PermissionError("explicit plaintext report export confirmation required")
    if (type(report) is not GeneratedPdfReport or report.language not in ("fr", "en")
            or type(report.data) is not bytes or not 1 <= len(report.data) <= MAX_PDF
            or not report.data.startswith(b"%PDF-") or not report.data.rstrip().endswith(b"%%EOF")):
        raise ValueError("bounded generated PDF expected")
    with ExitStack() as stack:
        root, native = _destination(backend, grant, directory, stack)
        path = _local(target)
        name = _NAME.fullmatch(path.name)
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
