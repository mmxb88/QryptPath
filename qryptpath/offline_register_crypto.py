"""Encrypted local observation register; distinct envelope from planning projects."""
import secrets
from pathlib import Path
from .offline_project import _key, SALT_SIZE
from .msp_backup_crypto import encrypt,decrypt
from .offline_observation_register import ObservationRegister, MAX_REGISTER
from .msp_report_publish import publish_report
from .core import identifier

MAGIC=b"QPOR\x01"
CONTEXT=b"qryptpath-observation-register-v1"
# The existing ordinary-file reader has a fixed 6 MB maximum.
MAX_ENVELOPE=MAX_REGISTER
OVERHEAD=len(MAGIC)+SALT_SIZE+5+12+16

def seal_register(register,password):
    if not isinstance(register,ObservationRegister):raise ValueError("invalid register")
    raw=register.serialize()
    if len(raw)>MAX_ENVELOPE-OVERHEAD:raise ValueError("encrypted register size limit")
    salt=secrets.token_bytes(SALT_SIZE)
    header=MAGIC+salt
    context=CONTEXT+header+register.tenant.encode("ascii")
    return header+encrypt(raw,_key(password,salt),context)

def open_register(envelope,tenant,password,*,authorized=False):
    if authorized is not True:raise PermissionError("explicit import consent required")
    identifier(tenant)
    offset=len(MAGIC)+SALT_SIZE
    if type(envelope) is not bytes or not OVERHEAD+1<=len(envelope)<=MAX_ENVELOPE or not envelope.startswith(MAGIC):
        raise ValueError("invalid encrypted register envelope")
    header=envelope[:offset]
    raw=decrypt(envelope[offset:],_key(password,header[len(MAGIC):]),CONTEXT+header+tenant.encode("ascii"))
    return ObservationRegister.restore(raw,tenant,authorized=True)

def save_register(path,register,password):
    path=Path(path)
    if path.suffix.lower()!=".qpr":raise ValueError("QPR extension required")
    publish_report(path,seal_register(register,password))
