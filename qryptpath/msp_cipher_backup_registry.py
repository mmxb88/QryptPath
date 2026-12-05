"""Dedicated registry interface for double-encrypted portfolio backups.

Only offline snapshots with independently supplied current checkpoints.
Ambiguous operations remain pending; never restore or activate a database.
"""
import hashlib
from .msp_backup_encrypted import EncryptedRegistry, _key
from .msp_backup_integrated import IntegratedExternal
from .msp_backup_keys import _admit
from .msp_backup_intent import _scope, _stage_blob, _read_receipt
from .msp_backup_recover import _recover_verified
from .msp_backup_publish import NAME
from .msp_encrypted_snapshot_backup import create, prepare
from .msp_witness import validate


class CipherBackupExternal(IntegratedExternal):
    """Dedicated laboratory service; never admit legacy backup purposes."""
    @staticmethod
    def _scope(kind, name):
        if type(kind) is not str or kind not in ('cipher-stage','cipher-finish'):
            raise ValueError('encrypted backup purpose required')
        if type(name) is not str or not NAME.fullmatch(name):
            raise ValueError('invalid backup name')


class CipherBackupRegistry(EncryptedRegistry):
    """The approved interface still requires an actual trusted deployment boundary."""
    def _backup(self, *args, **kwargs):
        raise PermissionError('legacy plaintext backup interface disabled')

    def _cipher_backup(self, writing, data_dir, receipt_dir, name, state_key,
                       portfolio_key, backup_key, receipt_key, context,
                       expected, source=None):
        keys=tuple(_key(k) for k in
                   (self.storage_key,state_key,portfolio_key,backup_key,receipt_key))
        if len(set(keys))!=5:
            raise ValueError('five distinct registry and backup keys required')
        cp=dict(validate(expected))
        kind='cipher-stage' if writing else 'cipher-finish'
        with self._transaction() as (_,policy,current):
            admitted=_admit(policy,current[1],backup_key,context,writing)
            scoped=(b'qryptpath-cipher-receipt-v1:'
                    +hashlib.sha256(admitted).digest()
                    +hashlib.sha256(b'qryptpath-portfolio-storage-v1:'+portfolio_key).digest())
            _scope(data_dir,receipt_dir,name,state_key,backup_key,receipt_key,scoped)
            ticket=self.external.begin_backup(current,kind,name)
            if writing:
                blob=create(source,state_key,portfolio_key,backup_key,scoped,cp)
                result=_stage_blob(data_dir,receipt_dir,name,blob,receipt_key,scoped,cp)
            else:
                p=_read_receipt(receipt_dir,name,receipt_key,scoped,cp)
                result=_recover_verified(data_dir,p['temporary'],name,p['digest'],
                    lambda blob: prepare(blob,state_key,portfolio_key,backup_key,scoped,cp))
        self.external.end_backup((current[0],current[1],True),kind,name,ticket)
        return result

    def stage_cipher(self,data_dir,receipt_dir,name,source,state_key,
                     portfolio_key,backup_key,receipt_key,context,expected):
        return self._cipher_backup(True,data_dir,receipt_dir,name,state_key,
            portfolio_key,backup_key,receipt_key,context,expected,source)

    def finish_cipher(self,data_dir,receipt_dir,name,state_key,portfolio_key,
                      backup_key,receipt_key,context,expected):
        return self._cipher_backup(False,data_dir,receipt_dir,name,state_key,
            portfolio_key,backup_key,receipt_key,context,expected)
