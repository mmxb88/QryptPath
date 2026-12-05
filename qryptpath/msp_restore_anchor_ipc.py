"""Linux laboratory IPC for an independently owned restore checkpoint.

One fixed client UID, one fixed service UID, no remote provisioning/advance.
Service-owned socket directory and root, trusted ancestors required.
No network transport, production activation or hardware anti-rollback.
"""
import hmac
import json
import os
import secrets
import socket
import stat
import struct
import sys
from contextlib import contextmanager
from pathlib import Path

from .msp_restore_anchor import RestoreAnchor, _private_root, _reference
from .msp_sqlite import encode, MAX_REV
from .msp_cipher_restore import RestoreRegistry
from .msp_witness import validate

LIMIT = 4096
TIMEOUT = 10


def _uid(value):
    if type(value) is not int or not 0 <= value < 2**32-1:
        raise ValueError('invalid peer uid')
    return value


def _peer(sock):
    return struct.unpack('3i', sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]


def _send(sock, value):
    raw = encode(value).encode('ascii')
    if len(raw) > LIMIT:
        raise ValueError('frame too large')
    sock.sendall(struct.pack('!I', len(raw)) + raw)


def _exact(sock, length):
    data = bytearray()
    while len(data) < length:
        part = sock.recv(length-len(data))
        if not part:
            raise EOFError('incomplete frame')
        data.extend(part)
    return bytes(data)


def _recv(sock):
    n = struct.unpack('!I', _exact(sock, 4))[0]
    if not 1 <= n <= LIMIT:
        raise ValueError('invalid frame length')
    raw = _exact(sock, n)
    value = json.loads(raw)
    if encode(value).encode('ascii') != raw or type(value) is not dict:
        raise ValueError('noncanonical frame')
    return value


def _socket_path(path, owner):
    if sys.platform != 'linux':
        raise RuntimeError('Linux peer credentials required')
    p = Path(os.path.abspath(path))
    info = p.parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != owner
            or stat.S_IMODE(info.st_mode) not in (0o711, 0o755)):
        raise PermissionError('service-owned socket directory required')
    return p


class AnchorServer:
    def __init__(self, anchor, socket_path, client_uid):
        if not isinstance(anchor, RestoreAnchor):
            raise ValueError('dedicated anchor required')
        self.client_uid = _uid(client_uid)
        if self.client_uid == os.geteuid():
            raise PermissionError('distinct service and client uid required')
        self.anchor = anchor
        self.path = _socket_path(socket_path, os.geteuid())
        _private_root(anchor.path)
        if self.path.parent == anchor.path.parent:
            raise ValueError('separate private root and socket directories required')

    def _reserve(self, ref):
        _private_root(self.anchor.path)
        with self.anchor._transaction() as db:
            identity, client, gen, current, pending = self.anchor._read(db)
            if pending is not None or gen == MAX_REV or not hmac.compare_digest(ref, current):
                raise PermissionError('checkpoint unavailable')
            tag = hmac.digest(self.anchor.key, encode(['qryptpath-ipc-restore-v1',
                identity, client, gen, current, secrets.token_hex(32)]).encode(), 'sha256').hex()
            self.anchor._write(db, (identity, client, gen, current, tag))
        return gen, ref, tag

    def _finish(self, reservation):
        gen, ref, tag = reservation
        with self.anchor._transaction() as db:
            identity, client, current_gen, current, pending = self.anchor._read(db)
            if (current_gen != gen or current != ref or pending is None
                    or not hmac.compare_digest(pending, tag)):
                raise PermissionError('reservation mismatch')
            self.anchor._write(db, (identity, client, gen+1, current, None))

    @contextmanager
    def listen(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.path))  # never unlink pre-existing entries
            try:
                os.chmod(self.path, 0o666)  # peer UID checked before reading
                listener.listen(4)
                yield listener
            finally:
                os.unlink(self.path)

    def serve_once(self, listener):
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(TIMEOUT)
            if _peer(conn) != self.client_uid:
                return False
            try:
                req = _recv(conn)
                if set(req) != {'context', 'checkpoint'} or type(req['context']) is not str:
                    raise ValueError('invalid request')
                context = bytes.fromhex(req['context'])
                if context.hex() != req['context']:
                    raise ValueError('invalid context')
                reservation = self._reserve(_reference(context, req['checkpoint']))
                _send(conn, {'generation': reservation[0], 'ok': True})
                if _recv(conn) != {'complete': True}:
                    raise PermissionError('completion required')
                self._finish(reservation)
                _send(conn, {'ok': True})
                return True
            except (ValueError, OSError, EOFError):
                # A durable reservation is NEVER cleared on loss or denial.
                try:
                    _send(conn, {'ok': False})
                except OSError:
                    pass
                return False


class AnchorClient:
    def __init__(self, socket_path, service_uid):
        self.service_uid = _uid(service_uid)
        if self.service_uid == os.geteuid():
            raise PermissionError('distinct service and client uid required')
        self.path = _socket_path(socket_path, self.service_uid)

    @contextmanager
    def guard(self, context, checkpoint):
        _reference(context, checkpoint)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(TIMEOUT)
            conn.connect(str(self.path))
            if _peer(conn) != self.service_uid:
                raise PermissionError('unexpected service uid')
            _send(conn, {'context': context.hex(), 'checkpoint': dict(validate(checkpoint))})
            response = _recv(conn)
            if (set(response) != {'ok','generation'} or response['ok'] is not True
                    or type(response['generation']) is not int or not 0 <= response['generation'] < MAX_REV):
                raise PermissionError('checkpoint reservation denied')
            yield response['generation']
            _send(conn, {'complete': True})
            if _recv(conn) != {'ok': True}:
                raise PermissionError('checkpoint completion uncertain')


class IsolatedRestoreRegistry(RestoreRegistry):
    """Opt-in client adapter; legacy APIs and client-held keys remain in scope."""
    def __init__(self, path, external, storage_key, *, anchor_client):
        if type(anchor_client) is not AnchorClient:
            raise ValueError('IPC anchor client required')
        self.anchor_client = anchor_client
        super().__init__(path, external, storage_key)

    def restore_cipher(self, data_dir, receipt_dir, name, destination_dir,
                       destination_name, state_key, portfolio_key, backup_key,
                       receipt_key, context, expected):
        cp = dict(validate(expected))
        with self.anchor_client.guard(context, cp):
            return super().restore_cipher(data_dir, receipt_dir, name, destination_dir,
                destination_name, state_key, portfolio_key, backup_key, receipt_key, context, cp)
