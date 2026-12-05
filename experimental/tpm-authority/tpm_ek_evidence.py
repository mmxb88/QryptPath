"""Offline, deliberately narrow direct-root RSA EK evidence check; no TPM access."""
import hashlib
import hmac
from datetime import datetime, timezone
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_der_public_key
from cryptography.x509.oid import ExtensionOID, ObjectIdentifier

EK = ObjectIdentifier('2.23.133.8.1')
ATTRS = {ObjectIdentifier('2.23.133.2.' + str(i)) for i in (1, 2, 3)}
LIMIT = 32768


def require(ok):
    if not ok:
        raise ValueError('EK evidence rejected')


def cert(raw):
    require(type(raw) is bytes and 0 < len(raw) <= LIMIT)
    c = x509.load_der_x509_certificate(raw)
    require(c.public_bytes(Encoding.DER) == raw)
    return c


def rsa_key(key):
    require(isinstance(key, rsa.RSAPublicKey) and 2048 <= key.key_size <= 4096
            and key.public_numbers().e == 65537)
    return key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)


def verify(leaf_der, root_der, root_pin, observed_spki, *, now=None):
    """Trusted external pin/time; only synthetic or explicitly supplied public inputs.
    Matching evidence never implies possession, physical origin, or authorization.
    """
    result = dict(status='rejected', evidence_verified=False, possession_verified=False,
                  hardware_verified=False, provisioning_authorized=False, runtime_authorized=False)
    try:
        require(type(root_pin) is str and len(root_pin) == 64)
        require(type(root_der) is bytes and len(root_der) <= LIMIT)
        require(hmac.compare_digest(hashlib.sha256(root_der).hexdigest(), root_pin))
        root, leaf = cert(root_der), cert(leaf_der)
        now = datetime.now(timezone.utc) if now is None else now
        require(isinstance(now, datetime) and now.utcoffset() is not None)
        for c in (root, leaf):
            require(c.not_valid_before_utc <= now <= c.not_valid_after_utc)
            require(c.signature_hash_algorithm.name in ('sha256', 'sha384', 'sha512'))
            rsa_key(c.public_key())
        root.verify_directly_issued_by(root)
        leaf.verify_directly_issued_by(root)
        bc, ku = ExtensionOID.BASIC_CONSTRAINTS, ExtensionOID.KEY_USAGE
        san, eku = ExtensionOID.SUBJECT_ALTERNATIVE_NAME, ExtensionOID.EXTENDED_KEY_USAGE
        # Deliberately refuse every unimplemented extension, including policy constraints.
        require({e.oid for e in root.extensions} == {bc, ku})
        require({e.oid for e in leaf.extensions} == {bc, ku, san, eku})
        for c in (root, leaf):
            require(c.extensions.get_extension_for_oid(bc).critical)
            require(c.extensions.get_extension_for_oid(ku).critical)
        require(root.extensions.get_extension_for_oid(bc).value.ca)
        require(root.extensions.get_extension_for_oid(ku).value.key_cert_sign)
        require(not leaf.extensions.get_extension_for_oid(bc).value.ca)
        usage = leaf.extensions.get_extension_for_oid(ku).value
        require(usage.key_encipherment and not any((usage.digital_signature, usage.content_commitment,
                usage.data_encipherment, usage.key_agreement, usage.key_cert_sign, usage.crl_sign)))
        require(list(leaf.extensions.get_extension_for_oid(eku).value) == [EK])
        names = leaf.extensions.get_extension_for_oid(san)
        require(not leaf.subject and names.critical and len(names.value) == 1)
        name = names.value[0]
        require(isinstance(name, x509.DirectoryName))
        attrs = list(name.value)
        require(len(attrs) == 3 and {a.oid for a in attrs} == ATTRS)
        require(all(isinstance(a.value, str) and 0 < len(a.value) <= 128 for a in attrs))
        require(type(observed_spki) is bytes and 0 < len(observed_spki) <= LIMIT)
        require(rsa_key(load_der_public_key(observed_spki)) == observed_spki == rsa_key(leaf.public_key()))
    except Exception:
        # No certificate fields, serials, identifiers or raw exception output.
        return result
    result.update(status='ek_evidence_verified_possession_unverified', evidence_verified=True)
    return result
