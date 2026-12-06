"""R10.2 classical signature lab; no persistent authority or production admission."""
import secrets
import threading
import time
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from external_freshness import Checkpoint, require_fresh

_DOMAIN = b'QryptPath/R10.2/freshness/Ed25519\x00'


def _message(nonce, checkpoint):
    if type(nonce) is not bytes or len(nonce) != 32 or type(checkpoint) is not Checkpoint:
        raise ValueError('invalid challenge or checkpoint')
    return (_DOMAIN + nonce + bytes.fromhex(checkpoint.identity)
            + checkpoint.sequence.to_bytes(1, 'big') + bytes.fromhex(checkpoint.history_digest))


@dataclass(frozen=True)
class Response:
    nonce: bytes
    checkpoint: Checkpoint
    signature: bytes


def respond(key, nonce, identity, read_latest):
    """Read the authority's latest state; never accept a caller-selected checkpoint."""
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError('signing key required')
    if type(nonce) is not bytes or len(nonce) != 32:
        raise ValueError('invalid nonce')
    latest = read_latest(identity)
    if type(latest) is not Checkpoint or latest.identity != identity:
        raise PermissionError('authority state unavailable or wrong identity')
    return Response(nonce, latest, key.sign(_message(nonce, latest)))


class Challenge:
    """One attempt, one pinned key, one local checkpoint; five-second lab window."""
    def __init__(self, public_key, local):
        if not isinstance(public_key, Ed25519PublicKey) or type(local) is not Checkpoint:
            raise ValueError('pinned key and local checkpoint required')
        self._key = public_key
        self._local = local
        self._nonce = secrets.token_bytes(32)
        self._issued = time.monotonic_ns()
        self._used = False
        self._lock = threading.Lock()

    @property
    def nonce(self):
        return self._nonce

    def verify(self, response):
        with self._lock:
            if self._used:
                raise PermissionError('challenge already consumed')
            self._used = True
            elapsed = time.monotonic_ns() - self._issued
            if not 0 <= elapsed <= 5_000_000_000:
                raise PermissionError('challenge expired')
            if (type(response) is not Response or type(response.nonce) is not bytes
                    or response.nonce != self._nonce or type(response.checkpoint) is not Checkpoint
                    or type(response.signature) is not bytes or len(response.signature) != 64):
                raise PermissionError('invalid response')
            try:
                self._key.verify(response.signature, _message(self._nonce, response.checkpoint))
            except InvalidSignature as exc:
                raise PermissionError('signature refused') from exc
            return require_fresh(self._local, response.checkpoint)
