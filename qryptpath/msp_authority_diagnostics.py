"""R6.6: read-only authority interruption diagnosis, never recovery.

Trusted quiescent maintenance only. Results are observations, not a
proof of cause or an authorization to resume. No digest/key export, reset,
retry, reconciliation, or state changes. The anchor must be independently
trusted and authenticated; simultaneous rollback remains undetectable.
"""
import hmac
import sqlite3

from .msp_authority_state_anchor import AuthorityAnchor,_commitment,_sequence
from .msp_external_store import _hex
from .msp_root_replay_witness import _receipt
from .msp_witness_authority_ipc import WitnessStore


def diagnose_authority(store,identity,*,anchor):
    if type(store) is not WitnessStore or not isinstance(anchor,AuthorityAnchor):
        raise PermissionError('dedicated store and external anchor required')
    identity=_hex(identity)
    def result(status,local=None,external=None):
        return dict(schema='qryptpath-authority-diagnostic-v1',status=status,
                    local_sequence=local,external_sequence=external,
                    recovery_authorized=False,runtime_authorized=False)
    # Hold the local transaction across the fresh external observation.
    # Do not construct AnchoredWitnessStore: it rejects mismatches on open.
    try:
        with store._transaction() as db:
            try:
                rows=store._validate(db)
                local=(_sequence(rows),_commitment(identity,rows))
            except (OSError,ValueError,TypeError,sqlite3.Error):
                return result('local_unverified')
            try:
                remote=_receipt(anchor.read(identity))
            except (OSError,ValueError,TypeError,EOFError,sqlite3.Error):
                return result('external_unverified',local[0])
            if local[0]==remote[0]:
                status=('matched' if hmac.compare_digest(local[1],remote[1])
                        else 'same_sequence_divergence')
            elif local[0]<remote[0]:
                status='external_ahead'
            else:
                status='local_ahead'
            return result(status,local[0],remote[0])
    except (OSError,ValueError,TypeError,sqlite3.Error):
        return result('local_unverified')
