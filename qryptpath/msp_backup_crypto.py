"""Opt-in AES-256-GCM envelope for offline backup bytes, not live SQLite."""
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b'QPBK\x01'
NONCE_SIZE = 12
TAG_SIZE = 16
MAX_BYTES = 16 * 1024 * 1024
MAX_CONTEXT = 1024


def _cipher(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('32-byte backup key required')
    return AESGCM(key)


def _aad(context):
    if type(context) is not bytes or not 1 <= len(context) <= MAX_CONTEXT:
        raise ValueError('invalid backup context')
    return MAGIC + len(context).to_bytes(2, 'big') + context


def encrypt(plaintext, key, context):
    """Encrypt a stable snapshot; caller owns key custody and nonce budget."""
    cipher, aad = _cipher(key), _aad(context)
    if type(plaintext) is not bytes or len(plaintext) > MAX_BYTES:
        raise ValueError('invalid backup size')
    nonce = secrets.token_bytes(NONCE_SIZE)
    return MAGIC + nonce + cipher.encrypt(nonce, plaintext, aad)


def decrypt(envelope, key, context):
    """Authenticate before returning bytes; never writes or restores a file."""
    cipher, aad = _cipher(key), _aad(context)
    offset = len(MAGIC) + NONCE_SIZE
    if (type(envelope) is not bytes or not offset+TAG_SIZE <= len(envelope) <= offset+TAG_SIZE+MAX_BYTES
            or not envelope.startswith(MAGIC)):
        raise ValueError('invalid backup envelope')
    try:
        return cipher.decrypt(envelope[len(MAGIC):offset], envelope[offset:], aad)
    except InvalidTag:
        raise PermissionError('backup authentication failed') from None
