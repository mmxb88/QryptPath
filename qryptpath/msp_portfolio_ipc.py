"""R5.50: opt-in service-owned portfolio RPC, Linux offline laboratory.

One configured UID, one private portfolio, no administrative RPC or remote
paths/keys. The service owns all data and crypto keys. An authenticated peer
still needs a portfolio credential/session and tenant authorization.
"""
import os
import socket
from contextlib import contextmanager

from .msp_anchored_portfolio import AnchoredPortfolio
from .msp_restore_anchor_ipc import _uid, _peer, _socket_path, _send, _recv, TIMEOUT

_FIELDS = {
    'login': {'credential'},
    'logout': {'token'},
    'read': {'token', 'tenant'},
    'put': {'token', 'tenant', 'document', 'expected_revision'},
}


def _request(req):
    if type(req) is not dict or type(req.get('op')) is not str:
        raise ValueError('invalid request')
    op = req['op']
    if op not in _FIELDS or set(req) != {'op'} | _FIELDS[op]:
        raise ValueError('unknown operation or fields')
    for field in ('credential', 'token', 'tenant'):
        if field in req and (type(req[field]) is not str or not 1 <= len(req[field]) <= 128):
            raise ValueError('invalid field')
    if op == 'put' and (type(req['document']) is not dict
                        or type(req['expected_revision']) is not int):
        raise ValueError('invalid put request')
    return op


class PortfolioServer:
    def __init__(self, portfolio, socket_path, client_uid):
        if type(portfolio) is not AnchoredPortfolio:
            raise PermissionError('anchored portfolio required')
        self.client_uid = _uid(client_uid)
        if self.client_uid == os.geteuid():
            raise PermissionError('distinct service and client uid required')
        self.path = _socket_path(socket_path, os.geteuid())
        self.portfolio = portfolio
        if self.path.parent in (portfolio._path.parent, portfolio.anchor.path.parent):
            raise ValueError('separate public socket directory required')

    @contextmanager
    def listen(self):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(str(self.path))
            try:
                os.chmod(self.path, 0o666)
                listener.listen(4)
                yield listener
            finally:
                os.unlink(self.path)

    def _dispatch(self, req):
        op = _request(req)
        p = self.portfolio
        if op == 'login':
            return p.login(req['credential'])
        if op == 'logout':
            return p.logout(req['token'])
        if op == 'read':
            return p.read(req['token'], req['tenant'])
        if op == 'put':
            return p.put(req['token'], req['tenant'], req['document'], req['expected_revision'])
        raise ValueError('unknown operation')

    def serve_once(self, listener):
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(TIMEOUT)
            if _peer(conn) != self.client_uid:
                return False
            try:
                req = _recv(conn)
                result = self._dispatch(req)
                _send(conn, {'ok': True, 'result': result})
                return True
            except (OSError, ValueError, EOFError, RecursionError):
                # No details, secrets, automatic retry, or rollback of a
                # committed audited operation after transport failure.
                try:
                    _send(conn, {'ok': False})
                except OSError:
                    pass
                return False


class PortfolioClient:
    def __init__(self, socket_path, service_uid):
        self.service_uid = _uid(service_uid)
        if self.service_uid == os.geteuid():
            raise PermissionError('distinct service and client uid required')
        self.path = _socket_path(socket_path, self.service_uid)

    def call(self, op, **fields):
        req = dict(fields, op=op)
        _request(req)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(TIMEOUT)
            conn.connect(str(self.path))
            if _peer(conn) != self.service_uid:
                raise PermissionError('unexpected service uid')
            _send(conn, req)
            response = _recv(conn)
            if set(response) != {'ok', 'result'} or response['ok'] is not True:
                raise PermissionError('operation denied or outcome uncertain; no automatic retry')
            return response['result']
