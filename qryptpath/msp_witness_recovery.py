"""Bounded recovery of a lost witness publication receipt.

Caller must independently retain the prior receipt AND the exact intended
checkpoint tag before sending a publication. Only the immediately following
publication can be recovered. This is read-only, not a retry or a freshness
oracle; simultaneous rollback of all independent anchors remains out of scope.
"""
import hmac
import json
from .msp_witness_store import WitnessStore,_hex,_receipt
from .msp_audit_checkpoint import authenticate,verify_checkpoint,_key
from .msp_archive_admission import _no_sidecars
from .msp_archive_chain import ZERO

def recover_publication(store,journal,*,prior_receipt,intended_tag,authorized=False):
    if authorized is not True:
        raise PermissionError('explicit lost receipt recovery required')
    if type(store) is not WitnessStore or not _hex(prior_receipt) or not _hex(intended_tag) or intended_tag==ZERO:
        raise ValueError('independent publication context required')
    _key(store._witness,journal)
    if hmac.compare_digest(store._key,journal._key) or store.path.parent==journal.path.parent:
        raise ValueError('independent custody required')
    _no_sidecars(store.path,rollback_recovery=True)
    with store.connection() as db:
        db.execute('BEGIN')
        seq,tip,record=store._scan(db)
        if seq==0 or record is None:
            raise ValueError('publication not proven')
        row=db.execute('SELECT previous,receipt FROM publications WHERE seq=?',(seq,)).fetchone()
        if row is None or not hmac.compare_digest(row[0],prior_receipt) or not hmac.compare_digest(row[1],tip):
            raise ValueError('immediate publication predecessor required')
        if not hmac.compare_digest(record['tag'],intended_tag):
            raise ValueError('intended publication mismatch')
        authenticate(record,store._witness,expected_tag=intended_tag)
        if not hmac.compare_digest(tip,_receipt(store._key,store.stream,seq,prior_receipt,record)):
            raise ValueError('publication receipt refused')
        proof=verify_checkpoint(journal,store._witness,record,expected_tag=intended_tag)
        if proof['unresolved_intents']:
            raise ValueError('unresolved audit intents refused for recovery')
        result=dict(sequence=seq,receipt=tip,record=record,recovered=True,
                    uncheckpointed_events=proof['uncheckpointed_events'],
                    external_freshness_verified=False)
    return result
