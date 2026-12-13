"""Strict optional offline leaf CRL check for the pinned PKI laboratory."""
import base64
import hashlib
import re
from datetime import timedelta, timezone

MAX_CRL = 128 * 1024
PEM_CRL = re.compile(rb"-----BEGIN X509 CRL-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END X509 CRL-----\s*")
VERIFY_ERROR = re.compile(rb"(?m)^error ([0-9]{1,3}) at ([0-9]{1,2}) depth")


def _pem_crl(der):
    encoded = base64.b64encode(der)
    lines = [encoded[n:n + 64] for n in range(0, len(encoded), 64)]
    return b"-----BEGIN X509 CRL-----\n" + b"\n".join(lines) + b"\n-----END X509 CRL-----\n"


def _der(raw):
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_CRL:
        raise ValueError("bounded CRL required")
    if raw.startswith(b"-----BEGIN"):
        block = PEM_CRL.fullmatch(raw)
        if block is None:
            raise ValueError("exactly one public CRL required")
        data = b"".join(block[1].splitlines())
        der = base64.b64decode(data, validate=True)
        if base64.b64encode(der) != data:
            raise ValueError("noncanonical CRL encoding")
        return der
    return raw


def _date(obj, attribute):
    value = getattr(obj, attribute + "_utc") if hasattr(obj, attribute + "_utc") else getattr(obj, attribute)
    return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


def check_leaf_crl(raw, now, workspace, call, verify_args, issuer_sha256):
    return _check_crl(raw, now, workspace, call, verify_args, issuer_sha256, intermediate=False)


def check_intermediate_crl(raw, now, workspace, call, verify_args, issuer_sha256):
    return _check_crl(raw, now, workspace, call, verify_args, issuer_sha256, intermediate=True)


def _check_crl(raw, now, workspace, call, verify_args, issuer_sha256, *, intermediate):
    """Run OpenSSL leaf-style revocation validation against exactly one target."""
    target = "candidate-1.pem" if intermediate else "candidate-0.pem"
    crl_name = "candidate-intermediate.crl" if intermediate else "candidate-leaf.crl"
    depths = [b"0", b"1"] if intermediate else [b"0", b"1", b"2"]
    scope = "intermediate-only" if intermediate else "server-leaf-only"
    record = {"scope": scope, "source": "explicit-offline-lab-crl",
              "issuer_candidate_sha256": issuer_sha256, "crl_sha256": None,
              "signature_verified": False, "status": "unknown", "reason": None}
    if raw is None:
        return record | {"reason": "no-crl-supplied"}
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        from cryptography.x509.oid import ExtensionOID, CRLEntryExtensionOID
    except ImportError:
        return record | {"reason": "crl-parser-unavailable"}
    try:
        der = _der(raw)
        crl = x509.load_der_x509_crl(der)
        if crl.public_bytes(Encoding.DER) != der or len(crl) > 4096:
            raise ValueError("CRL encoding or size outside policy")
        allowed = {ExtensionOID.AUTHORITY_KEY_IDENTIFIER, ExtensionOID.CRL_NUMBER}
        if {e.oid for e in crl.extensions} != allowed or any(e.critical for e in crl.extensions):
            raise ValueError("only full direct CRLs with AKI and CRL number allowed")
        aki = crl.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value
        if aki.key_identifier is None or aki.authority_cert_issuer is not None:
            raise ValueError("CRL issuer identifier outside profile")
        last, nxt = _date(crl, "last_update"), _date(crl, "next_update")
        if nxt is None or not last < nxt or nxt - last > timedelta(days=7):
            raise ValueError("CRL lifetime outside profile")
        serials = set()
        for item in crl:
            if item.serial_number in serials or _date(item, "revocation_date") > last:
                raise ValueError("ambiguous CRL entry")
            serials.add(item.serial_number)
            for ext in item.extensions:
                if (ext.critical or ext.oid != CRLEntryExtensionOID.CRL_REASON
                        or ext.value.reason == x509.ReasonFlags.remove_from_crl):
                    raise ValueError("partial or indirect CRL entry refused")
    except (ValueError, TypeError, OverflowError, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
        return record | {"reason": "crl-invalid-or-outside-profile"}
    record["crl_sha256"] = hashlib.sha256(der).hexdigest()
    if not last <= now < nxt:
        return record | {"reason": "crl-freshness-refused"}
    (workspace / crl_name).write_bytes(_pem_crl(der))
    checked = call([*verify_args, "-crl_check", "-CRLfile", crl_name,
                    "-show_chain", target], workspace)
    native_error = VERIFY_ERROR.search(checked.stderr)
    if checked.returncode == 0 and re.findall(rb"(?m)^depth=([0-9]+):", checked.stdout) == depths:
        status = "not-listed-in-verified-lab-crl"
    elif checked.returncode != 0 and native_error and native_error.groups() == (b"23", b"0"):
        status = "revoked-in-verified-lab-crl"
    else:
        return record | {"reason": "native-crl-refused"}
    return record | {"signature_verified": True, "status": status,
                     "this_update": last.isoformat(), "next_update": nxt.isoformat(),
                     "checked_at": now.isoformat()}
