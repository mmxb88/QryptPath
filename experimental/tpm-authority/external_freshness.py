"""Experimental read-only freshness comparison, not a trust provider."""
import hmac
import re
from dataclasses import dataclass

_HEX = re.compile(r'[0-9a-f]{64}')

@dataclass(frozen=True)
class Checkpoint:
    identity: str
    sequence: int
    history_digest: str

    def __post_init__(self):
        if (type(self.identity) is not str or not _HEX.fullmatch(self.identity)
                or type(self.history_digest) is not str or not _HEX.fullmatch(self.history_digest)
                or type(self.sequence) is not int or not 0 <= self.sequence < 256):
            raise ValueError('invalid checkpoint')


def require_fresh(local, trusted_latest):
    """Exact match only; caller must obtain authenticated, current, independent evidence.

    No I/O, writes, recovery, retries or freshness assertion about the source itself.
    A cached or rolled-back external checkpoint does not meet the contract.
    """
    if type(local) is not Checkpoint or type(trusted_latest) is not Checkpoint:
        raise PermissionError('independent checkpoint required')
    if (not hmac.compare_digest(local.identity, trusted_latest.identity)
            or local.sequence != trusted_latest.sequence
            or not hmac.compare_digest(local.history_digest, trusted_latest.history_digest)):
        raise PermissionError('checkpoint mismatch')
    return local
