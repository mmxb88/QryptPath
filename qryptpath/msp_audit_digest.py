"""Byte-compatible fast path for canonical audit event serialization.

No MAC, key derivation, history, integrity or durability policy changes.
Unusual inputs use the original JSON implementation, including escapes.
"""
import hmac
import re
from .msp_service_audit import AuditJournal,OPS,STATES

CORRELATION=re.compile(r'[0-9a-f]{32}\Z')
STAMP=re.compile(r'[0-9T:Z+.\- ]{1,64}\Z')

def digest(self,seq,stamp,correlation,operation,state,previous):
    if (type(seq) is int and type(stamp) is str and STAMP.fullmatch(stamp)
        and type(correlation) is str and CORRELATION.fullmatch(correlation)
        and type(operation) is str and operation in OPS
        and type(state) is str and state in STATES
        and type(previous) is bytes and len(previous)==32):
        # All string fields are ASCII without JSON escape characters;
        # OPS/STATES are fixed safe literals. Exactly the legacy JSON bytes.
        raw=f'[{seq},"{stamp}","{correlation}","{operation}","{state}","{previous.hex()}"]'.encode('ascii')
        return hmac.digest(self._mac_key,raw,'sha256')
    return AuditJournal.digest(self,seq,stamp,correlation,operation,state,previous)
