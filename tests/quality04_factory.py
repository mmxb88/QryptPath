"""Only synthetic CI scope and disposable local files."""
import secrets
from qryptpath.quality_cipher_index_04 import EncryptedQualityIndex
_KEY=secrets.token_bytes(32)
def open_index(path,tenant,*,create,authorized):
    return EncryptedQualityIndex(path,tenant,key=_KEY,create=create,authorized=authorized)
