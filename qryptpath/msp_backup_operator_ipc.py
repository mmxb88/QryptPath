"""R5.51 isolated backup/restore operator endpoint, Linux laboratory.

One fixed portfolio and backup slot, service-owned keys and paths.
Only a separately configured operator UID may request operations.
No activation, remote provisioning, remote paths or checkpoint selection.
"""
import os
import socket
from pathlib import Path
from .msp_anchored_portfolio import AnchoredPortfolio
from .msp_backup_encrypted import _connect, _key
from .msp_backup_intent import _directory
from .msp_backup_publish import NAME
from .msp_cipher_restore import RestoreRegistry, RestoreExternal, DEST
from .msp_restore import _inspect_connection
from .msp_restore_anchor import _private_root
from .msp_restore_anchor_ipc import _uid, _peer, _socket_path, _recv, _send, TIMEOUT
from .msp_portfolio_ipc import PortfolioServer

OPS = ('stage', 'finish', 'restore')


class BackupOperatorServer:
    """Dedicated operator socket; no portfolio-user or generic admin endpoint."""
    listen = PortfolioServer.listen

    def __init__(self, portfolio, registry, socket_path, operator_uid, portfolio_uid,
                 *, data_dir, receipt_dir, destination_dir, name, destination_name,
                 backup_key, receipt_key):
        if type(portfolio) is not AnchoredPortfolio or type(registry) is not RestoreRegistry:
            raise PermissionError('dedicated managed portfolio and registry required')
        from .msp_root_replay_witness import WitnessedMutationAnchor, WitnessedRestoreExternal
        if type(registry.external) not in (RestoreExternal, WitnessedRestoreExternal):
            raise PermissionError('dedicated policy service required')
        if ((type(portfolio.anchor) is WitnessedMutationAnchor) !=
                (type(registry.external) is WitnessedRestoreExternal)):
            raise PermissionError('both roots must use the witness profile')
        self.operator_uid, self.portfolio_uid = _uid(operator_uid), _uid(portfolio_uid)
        if len({os.geteuid(), self.operator_uid, self.portfolio_uid}) != 3:
            raise PermissionError('three distinct service, operator and portfolio UIDs required')
        if (type(name) is not str or not NAME.fullmatch(name)
                or type(destination_name) is not str or not DEST.fullmatch(destination_name)):
            raise ValueError('invalid fixed backup slot')
        if (portfolio.anchor.identity != registry.external.identity
                or portfolio.anchor.client != registry.external.client):
            raise PermissionError('policy and checkpoint identity mismatch')
        self.backup_key, self.receipt_key = _key(backup_key), _key(receipt_key)
        keys = (portfolio._key, portfolio._storage_key, portfolio.anchor.key,
                registry.storage_key, registry.external.key, self.backup_key, self.receipt_key)
        if len(set(keys)) != len(keys):
            raise ValueError('seven distinct service keys required')
        self.path = _socket_path(socket_path, os.geteuid())
        self.portfolio, self.registry = portfolio, registry
        self.data_dir, self.receipt_dir, self.destination_dir = (
            Path(os.path.abspath(p)) for p in (data_dir, receipt_dir, destination_dir))
        dirs = (portfolio._path.parent, portfolio.anchor.path.parent, registry.path.parent,
                registry.external.path.parent, self.data_dir, self.receipt_dir, self.destination_dir)
        identities = []
        for directory in dirs:
            with _directory(directory) as fd:
                st = os.fstat(fd)
                identities.append((st.st_dev, st.st_ino))
        if len(set(identities)) != len(identities):
            raise ValueError('distinct private service directories required')
        for path in (portfolio._path, portfolio.anchor.path, registry.path, registry.external.path):
            _private_root(path)
        self.name, self.destination_name = name, destination_name

    def _checkpoint(self):
        p = self.portfolio
        db = _connect(p._path, p._storage_key)
        try:
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
            if db.execute('PRAGMA cipher_integrity_check').fetchall():
                raise PermissionError('portfolio integrity mismatch')
            return _inspect_connection(db, p._key)
        finally:
            db.close()

    def _dispatch(self, req):
        if (type(req) is not dict or set(req) != {'op'}
                or type(req['op']) is not str or req['op'] not in OPS):
            raise ValueError('unknown operator request')
        op = req['op']
        p, r = self.portfolio, self.registry
        cp = self._checkpoint()
        args = (p._key, p._storage_key, self.backup_key, self.receipt_key, p.context, cp)
        # Never hold a portfolio DB transaction while acquiring the anchor.
        # The shared anchor prevents any managed mutation from committing
        # during this operation. Trusted service writers must use R5.49.
        with p.anchor.guard(p.context, cp):
            if op == 'stage':
                r.stage_cipher(self.data_dir, self.receipt_dir, self.name, p._path, *args)
            elif op == 'finish':
                r.finish_cipher(self.data_dir, self.receipt_dir, self.name, *args)
            else:
                r.restore_cipher(self.data_dir, self.receipt_dir, self.name,
                    self.destination_dir, self.destination_name, *args)
        return dict(operation=op, restore_executed=op == 'restore', runtime_authorized=False)

    def serve_once(self, listener):
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(TIMEOUT)
            if _peer(conn) != self.operator_uid:
                return False
            try:
                result = self._dispatch(_recv(conn))
                _send(conn, {'ok': True, 'result': result})
                return True
            except (OSError, ValueError, EOFError, RecursionError):
                try:
                    _send(conn, {'ok': False})
                except OSError:
                    pass
                return False


class BackupOperatorClient:
    def __init__(self, socket_path, service_uid):
        self.service_uid = _uid(service_uid)
        if self.service_uid == os.geteuid():
            raise PermissionError('distinct service uid required')
        self.path = _socket_path(socket_path, self.service_uid)

    def call(self, op):
        if type(op) is not str or op not in OPS:
            raise ValueError('unknown operation')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(TIMEOUT)
            conn.connect(str(self.path))
            if _peer(conn) != self.service_uid:
                raise PermissionError('unexpected service uid')
            _send(conn, {'op': op})
            response = _recv(conn)
            if set(response) != {'ok','result'} or response['ok'] is not True:
                raise PermissionError('operation denied or outcome uncertain; no automatic retry')
            return response['result']
