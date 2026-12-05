"""R5.46 offline restore candidate; trusted private Linux directories only.

No replacement, activation, key rotation, or automatic pending-state recovery.
The caller must independently protect the current portfolio checkpoint.
"""
import hashlib
import os
import re
import stat
from pathlib import Path
from .msp_backup_encrypted import _key
from .msp_backup_intent import _directory, _scope, _read_receipt, _write
from .msp_backup_keys import _admit
from .msp_backup_recover import _verified
from .msp_cipher_backup_registry import CipherBackupExternal, CipherBackupRegistry
from .msp_encrypted_snapshot_backup import prepare, _read
from .msp_witness import validate

DEST = re.compile(r'[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}\.db', re.ASCII)


class RestoreExternal(CipherBackupExternal):
    @staticmethod
    def _scope(kind, name):
        if type(kind) is str and kind == 'cipher-restore':
            CipherBackupExternal._scope('cipher-finish', name)
        else:
            CipherBackupExternal._scope(kind, name)


def _absent(fd, name):
    for suffix in ('', '-wal', '-shm', '-journal'):
        try:
            os.stat(name + suffix, dir_fd=fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise FileExistsError('destination or database sidecar already exists')


class RestoreRegistry(CipherBackupRegistry):
    """Dedicated offline laboratory interface, not a process trust boundary."""
    def restore_cipher(self, data_dir, receipt_dir, name, destination_dir,
                       destination_name, state_key, portfolio_key, backup_key,
                       receipt_key, context, expected):
        if not isinstance(self.external, RestoreExternal):
            raise PermissionError('dedicated restore service required')
        keys = tuple(_key(k) for k in
                     (self.storage_key, state_key, portfolio_key, backup_key, receipt_key))
        if len(set(keys)) != 5:
            raise ValueError('five distinct registry and backup keys required')
        if type(destination_name) is not str or not DEST.fullmatch(destination_name):
            raise ValueError('invalid restore destination')
        cp = dict(validate(expected))
        kind = 'cipher-restore'
        with _directory(destination_dir) as out:
            for other in (data_dir, receipt_dir, self.path.parent, self.external.path.parent):
                if os.path.samestat(os.fstat(out), os.stat(other)):
                    raise ValueError('separate restore directory required')
            _absent(out, destination_name)
            with self._transaction() as (_, policy, current):
                admitted = _admit(policy, current[1], backup_key, context, False)
                scoped = (b'qryptpath-cipher-receipt-v1:'
                          + hashlib.sha256(admitted).digest()
                          + hashlib.sha256(b'qryptpath-portfolio-storage-v1:' + portfolio_key).digest())
                _scope(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, scoped)
                ticket = self.external.begin_backup(current, kind, name)
                receipt = _read_receipt(receipt_dir, name, receipt_key, scoped, cp)
                # Only the final published envelope is eligible, never a staged file.
                with _directory(data_dir) as src:
                    blob = _verified(src, name, receipt['digest'], lambda _: None)
                checked = prepare(blob, state_key, portfolio_key, backup_key, scoped, cp)
                raw = checked['snapshot']
                _absent(out, destination_name)
                _write(out, destination_name, raw)
                # Compare the durable ciphertext before acknowledging the reservation.
                target = Path(destination_dir) / destination_name
                st = os.stat(destination_name, dir_fd=out, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or not os.path.samestat(st, target.lstat()):
                    raise PermissionError('destination identity changed')
                if _read(target) != raw:
                    raise PermissionError('restored ciphertext mismatch')
            self.external.end_backup((current[0], current[1], True), kind, name, ticket)
        return dict(name=destination_name, size=len(raw),
                    sha256=hashlib.sha256(raw).hexdigest(), checkpoint=checked['checkpoint'],
                    restore_executed=True, runtime_authorized=False)
