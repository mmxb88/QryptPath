"""Read selected public X.509 evidence without treating decode failures as removals."""
import base64
import hashlib
from pathlib import Path

from .offline_planner import read_selected_file
from .offline_public_certificates import MAX_INPUT, MAX_ROWS, PEM


def _value(raw, offset, limit, tag):
    if offset + 2 > limit or raw[offset] != tag:
        raise ValueError("unexpected DER tag")
    size = raw[offset + 1]
    start = offset + 2
    if size >= 128:
        n = size & 127
        if not 1 <= n <= 4 or start + n > limit or raw[start] == 0:
            raise ValueError("invalid DER length")
        size = int.from_bytes(raw[start:start + n], "big")
        if size < 128:
            raise ValueError("noncanonical DER length")
        start += n
    if size == 0 or start + size > limit:
        raise ValueError("invalid DER bounds")
    return start, start + size


def _serial_status(raw):
    outer, end = _value(raw, 0, len(raw), 48)
    if end != len(raw):
        raise ValueError("trailing DER data")
    start, stop = _value(raw, outer, end, 48)
    if raw[start] == 160:  # Optional explicit X.509 version.
        start = _value(raw, start, stop, 160)[1]
    a, b = _value(raw, start, stop, 2)
    blob = raw[a:b]
    if len(blob) > 1 and ((blob[0] == 0 and blob[1] < 128) or
                          (blob[0] == 255 and blob[1] >= 128)):
        raise ValueError("noncanonical DER integer")
    return "negative" if blob[0] >= 128 else "zero" if blob == b"\x00" else "positive"


def inspect_bundle(path, *, authorized=False):
    if authorized is not True:
        raise PermissionError("explicit read-only authorization required")
    from cryptography import x509
    path = Path(path)
    if path.suffix.lower() not in (".crt", ".pem", ".cer", ".der"):
        raise ValueError("public certificate file required")
    raw = read_selected_file(path, limit=MAX_INPUT)
    if b"-----BEGIN" in raw:
        blocks, cursor = [], 0
        for match in PEM.finditer(raw):
            if raw[cursor:match.start()].strip() or len(blocks) >= MAX_ROWS:
                raise ValueError("incomplete certificate-only PEM")
            text = b"".join(match.group(1).splitlines())
            der = base64.b64decode(text, validate=True)
            if base64.b64encode(der) != text:
                raise ValueError("noncanonical certificate base64")
            blocks.append(der)
            cursor = match.end()
        if not blocks or raw[cursor:].strip():
            raise ValueError("incomplete certificate-only PEM")
    else:
        blocks = [raw]
    rows = {}
    for der in blocks:
        fp = hashlib.sha256(der).hexdigest()
        if fp in rows:
            continue
        try:
            serial = _serial_status(der)
        except ValueError:
            serial = "unknown"
        row = {"sha256": fp, "serial_status": serial, "status": "unparsed"}
        try:
            cert = x509.load_der_x509_certificate(der)
            row.update(public_key_oid=cert.public_key_algorithm_oid.dotted_string,
                       signature_oid=cert.signature_algorithm_oid.dotted_string,
                       not_after=cert.not_valid_after_utc.isoformat(), status="parsed")
        except (ValueError, AttributeError):
            # The observed bytes still exist. No trust, validity or deletion
            # inference for an uninterpretable element.
            pass
        rows[fp] = row
    ordered = [rows[k] for k in sorted(rows)]
    return {"complete": all(r["status"] == "parsed" for r in ordered),
            "deletion_verified": False, "rows": ordered}



def comparison(previous, current, *, same_scope=False):
    """Only a complete same-scope pair can report certificate non-observation."""
    if same_scope is not True:
        raise ValueError("same collection scope must be established")
    if previous.get("complete") is not True or current.get("complete") is not True:
        return {"status": "incomplete", "added": None, "not_reobserved": None,
                "deletion_verified": False}
    before = {r["sha256"] for r in previous["rows"]}
    after = {r["sha256"] for r in current["rows"]}
    return {"status": "compared", "added": len(after - before),
            "not_reobserved": len(before - after), "deletion_verified": False}

