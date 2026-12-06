"""R10.3: ML-DSA-65 via trusted OpenSSL CLI; isolated laboratory only."""
import secrets
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from external_freshness import Checkpoint, require_fresh

_DOMAIN = b'QryptPath/R10.3/freshness/ML-DSA-65\x00'
_SPKI = bytes.fromhex('308207b2300b0609608648016503040312038207a100')
_SIGNATURE_SIZE = 3309
_WINDOW = 5_000_000_000


def _run(*args):
    try:
        return subprocess.run(['/usr/bin/openssl', *args], check=True,
                              stdin=subprocess.DEVNULL, capture_output=True,
                              timeout=3, env={'PATH': '/usr/bin:/bin',
                                              'OPENSSL_CONF': '/dev/null', 'LC_ALL': 'C'}).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise PermissionError('ML-DSA backend refused or unavailable') from exc


def _public(der):
    if type(der) is not bytes or len(der) != 1974 or not der.startswith(_SPKI):
        raise ValueError('canonical ML-DSA-65 SPKI required')
    return der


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


def respond(private_path, pinned_public, nonce, identity, read_latest):
    """Trusted private key path and independent latest-state reader required."""
    _public(pinned_public)
    if type(nonce) is not bytes or len(nonce) != 32:
        raise ValueError('invalid nonce')
    path = str(Path(private_path).resolve(strict=True))
    if _public(_run('pkey', '-in', path, '-pubout', '-outform', 'DER')) != pinned_public:
        raise PermissionError('signing key mismatch')
    latest = read_latest(identity)
    if type(latest) is not Checkpoint or latest.identity != identity:
        raise PermissionError('authority state unavailable or wrong identity')
    with tempfile.TemporaryDirectory() as directory:
        msg = Path(directory) / 'message'
        msg.write_bytes(_message(nonce, latest))
        sig = _run('pkeyutl', '-sign', '-rawin', '-inkey', path, '-in', str(msg))
    if len(sig) != _SIGNATURE_SIZE:
        raise PermissionError('unexpected signature length')
    return Response(nonce, latest, sig)


class Challenge:
    def __init__(self, pinned_public, local):
        self._public = _public(pinned_public)
        if type(local) is not Checkpoint:
            raise ValueError('checkpoint required')
        self._local = local
        self._nonce = secrets.token_bytes(32)
        self._issued = time.monotonic_ns()
        self._used = False
        self._lock = threading.Lock()

    @property
    def nonce(self):
        return self._nonce

    def _check_time(self):
        if not 0 <= time.monotonic_ns() - self._issued <= _WINDOW:
            raise PermissionError('challenge expired')

    def verify(self, response):
        with self._lock:
            if self._used:
                raise PermissionError('challenge consumed')
            self._used = True
            self._check_time()
            if (type(response) is not Response or type(response.nonce) is not bytes
                    or response.nonce != self._nonce or type(response.checkpoint) is not Checkpoint
                    or type(response.signature) is not bytes or len(response.signature) != _SIGNATURE_SIZE):
                raise PermissionError('invalid response')
            with tempfile.TemporaryDirectory() as directory:
                pub, msg, sig = [Path(directory) / n for n in ('pub', 'msg', 'sig')]
                pub.write_bytes(self._public)
                msg.write_bytes(_message(self._nonce, response.checkpoint))
                sig.write_bytes(response.signature)
                _run('pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
                     '-inkey', str(pub), '-in', str(msg), '-sigfile', str(sig))
            self._check_time()
            return require_fresh(self._local, response.checkpoint)
