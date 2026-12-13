"""Opt-in TLS negotiation observation for explicit loopback lab endpoints only."""
import hashlib
import ipaddress
import socket
import ssl

SCHEMA = "qryptpath-loopback-tls-r8"
_VERSIONS = {"TLSv1.2": ssl.TLSVersion.TLSv1_2, "TLSv1.3": ssl.TLSVersion.TLSv1_3}
_TIMEOUT = 2.0


def _refusal(reason):
    return {"schema": SCHEMA, "state": "refused", "reason": reason}


def observe_tls(host, port, ca_pem, *, protocol="TLSv1.3", authorized=False):
    """Preserve the R8 report format and default lab policy."""
    return _observe_tls(host, port, ca_pem, protocol=protocol, authorized=authorized, capture=None)


def _observe_tls(host, port, ca_pem, *, protocol, authorized, capture):
    """Negotiate one verified TLS handshake without DNS or application data.

    Lab trust is explicit (never the system store), and identity is checked
    against an IP SAN. The result describes this handshake, not OS policy.
    """
    if authorized is not True:
        return _refusal("not_authorized")
    if not (
        type(host) is str and 1 <= len(host) <= 45 and "%" not in host
        and type(port) is int and 1 <= port <= 65535
        and type(protocol) is str and protocol in _VERSIONS
        and type(ca_pem) is str and 1 <= len(ca_pem) <= 65536
    ):
        return _refusal("invalid_parameters")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return _refusal("not_loopback")
    if not ip.is_loopback or getattr(ip, "ipv4_mapped", None) is not None:
        return _refusal("not_loopback")
    if not hasattr(ssl.SSLSocket, "get_verified_chain"):
        return _refusal("verified_chain_unavailable")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = _VERSIONS[protocol]
        ctx.load_verify_locations(cadata=ca_pem)
    except (ValueError, ssl.SSLError):
        return _refusal("invalid_trust_bundle")
    address = (str(ip), port)
    try:
        with socket.socket(
            socket.AF_INET if ip.version == 4 else socket.AF_INET6,
            socket.SOCK_STREAM,
        ) as raw:
            raw.settimeout(_TIMEOUT)
            raw.connect(address)
            with ctx.wrap_socket(raw, server_hostname=str(ip)) as conn:
                chain = conn.get_verified_chain()
                leaf = conn.getpeercert(binary_form=True)
                if not chain or not leaf or chain[0] != leaf or conn.version() != protocol:
                    return _refusal("negotiation_evidence_incomplete")
                detail = {} if capture is None else {"observed_detail": capture(conn, leaf)}
                return {
                    "schema": SCHEMA,
                    "state": "observed",
                    **detail,
                    "protocol": conn.version(),
                    "cipher_suite": conn.cipher()[0],
                    "leaf_sha256": hashlib.sha256(leaf).hexdigest(),
                    "verified_chain_sha256": [hashlib.sha256(cert).hexdigest() for cert in chain],
                }
    except ssl.SSLCertVerificationError:
        return _refusal("certificate_verification_failed")
    except TimeoutError:
        return _refusal("timeout")
    except (OSError, ssl.SSLError):
        return _refusal("connection_or_handshake_failed")
