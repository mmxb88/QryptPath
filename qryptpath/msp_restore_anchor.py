"""R5.47: independently protected checkpoint prototype for offline restores.

The root directory and ancestors must be exclusively controlled by a trusted
service. A replay of that entire root is outside this local prototype's model.
No runtime activation, service isolation, or automatic recovery is claimed.
"""
import hashlib
import hmac
import os
import stat
from contextlib import contextmanager
from .msp_backup_encrypted import _key, _path
from .msp_cipher_restore import RestoreRegistry
from .msp_encrypted_snapshot_backup import _read, _verify
from .msp_external_store import PersistentExternal
from .msp_sqlite import encode, MAX_REV
from .msp_witness import validate


def _reference(context, cp):
    if type(context) is not bytes or not 1 <= len(context) <= 1024:
        raise ValueError('invalid checkpoint scope')
    return hashlib.sha256(encode(['qryptpath-restore-anchor-v1',
        hashlib.sha256(context).hexdigest(), dict(validate(cp))]).encode()).hexdigest()


def _private_root(path):
    p = _path(path)
    st = p.lstat()
    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o600 or st.st_nlink != 1):
        raise PermissionError('private independent root required')
    return p


class RestoreAnchor(PersistentExternal):
    """Dedicated service prototype: only verified descendant advancement."""
    def __init__(self, path, identity, client_key, service_key):
        super().__init__(_private_root(path), identity, client_key, service_key)

    @classmethod
    def initialize(cls, *args, **kwargs):
        raise PermissionError('explicit trusted provisioning required')

    @classmethod
    def provision(cls, path, identity, client_key, service_key, snapshot,
                  state_key, storage_key, context, checkpoint):
        keys = tuple(_key(k) for k in (client_key, service_key, state_key, storage_key))
        if len(set(keys)) != len(keys):
            raise ValueError('distinct anchor and portfolio keys required')
        cp = dict(validate(checkpoint))
        p = _path(path)
        if os.path.samefile(p.parent, _path(snapshot).parent):
            raise ValueError('independent root directory required')
        _verify(_read(snapshot), state_key, storage_key, cp)
        # Fresh exclusive root; trusted bootstrap must supply the current state.
        return super().initialize(p, identity, client_key, service_key,
                                  _reference(context, cp))

    def claim(self, *args, **kwargs):
        raise PermissionError('generic claim disabled')

    def finish(self, *args, **kwargs):
        raise PermissionError('generic finish disabled')

    @contextmanager
    def guard(self, context, checkpoint):
        ref = _reference(context, checkpoint)
        # Hold an exclusive SQLite writer reservation across the entire restore.
        # No checkpoint advance can commit while this guard is held.
        _private_root(self.path)
        with self._transaction() as db:
            _, _, generation, current, pending = self._read(db)
            if pending is not None or not hmac.compare_digest(current, ref):
                raise PermissionError('checkpoint not current')
            yield generation

    def advance(self, snapshot, state_key, storage_key, context, expected, successor):
        keys = tuple(_key(k) for k in (self.key, state_key, storage_key))
        if len(set(keys)) != len(keys):
            raise ValueError('distinct anchor and portfolio keys required')
        old, new = dict(validate(expected)), dict(validate(successor))
        before, after = _reference(context, old), _reference(context, new)
        _private_root(self.path)
        if os.path.samefile(self.path.parent, _path(snapshot).parent):
            raise ValueError('independent root directory required')
        with self._transaction() as db:
            identity, client, generation, current, pending = self._read(db)
            if (pending is not None or not hmac.compare_digest(current, before)
                    or generation == MAX_REV or new['sequence'] <= old['sequence']):
                raise PermissionError('anchor advancement denied')
            _verify(_read(snapshot), state_key, storage_key, new, anchor=old)
            self._write(db, (identity, client, generation+1, after, None))
        return generation+1


class AnchoredRestoreRegistry(RestoreRegistry):
    """Opt-in restore only; parent interfaces are not an isolation boundary."""
    def __init__(self, path, external, storage_key, *, anchor):
        if not isinstance(anchor, RestoreAnchor):
            raise PermissionError('dedicated checkpoint anchor required')
        if (anchor.identity != external.identity or anchor.client != external.client
                or anchor.key == external.key or anchor.key == storage_key):
            raise PermissionError('anchor identity or key mismatch')
        root = _path(anchor.path).parent
        if any(os.path.samefile(root, p) for p in
               (_path(path).parent, external.path.parent)):
            raise ValueError('independent root directory required')
        self.anchor = anchor
        super().__init__(path, external, storage_key)

    def restore_cipher(self, data_dir, receipt_dir, name, destination_dir,
                       destination_name, state_key, portfolio_key, backup_key,
                       receipt_key, context, expected):
        if self.anchor.key in (state_key, portfolio_key, backup_key, receipt_key):
            raise ValueError('anchor key must be distinct')
        if any(os.path.samefile(self.anchor.path.parent, p)
               for p in (data_dir, receipt_dir, destination_dir)):
            raise ValueError('independent root directory required')
        cp = dict(validate(expected))
        with self.anchor.guard(context, cp):
            return super().restore_cipher(data_dir, receipt_dir, name, destination_dir,
                destination_name, state_key, portfolio_key, backup_key, receipt_key,
                context, cp)
