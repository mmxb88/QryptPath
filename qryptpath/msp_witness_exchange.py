"""Detached authenticated checkpoint exchange for trusted exporter/custodian.

Only the exporter opens the active journal. The custodian accepts a bounded
HMAC-authenticated attestation of a verified prefix, not the database or its
keys. The shared witness key authenticates the exporter; a compromised holder
can attest false future history. Custody cannot independently reconstruct the
audit chain from these metadata. No remote transport or rollback oracle.
"""
import hmac
import json
from .msp_audit_checkpoint import authenticate,issue_checkpoint
from .msp_witness_store import WitnessStore,_receipt,_hex,MAX_PUBLICATIONS
from .msp_archive_admission import _no_sidecars
from .msp_archive_chain import ZERO

DOMAIN=b'QryptPath detached checkpoint exchange v1'
MAX_PACKET=4096
BINDING=('stream','ordinal','catalog_tip','successor_id','genesis','prior_events')

def _mac(key,previous,prior_tag,record):
    raw=json.dumps([1,previous,prior_tag,record['tag']],separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN,'sha256'),raw,'sha256').hex()

def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError('duplicate packet field')
        result[k]=v
    return result

def decode_packet(raw,key):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_PACKET or type(key) is not bytes or len(key)!=32:
        raise ValueError('bounded authenticated packet required')
    try:
        packet=json.loads(raw.decode('ascii'),object_pairs_hook=_unique)
    except (UnicodeError,ValueError,RecursionError) as exc:
        raise ValueError('invalid checkpoint packet') from exc
    if type(packet) is not dict or set(packet)!={'version','previous','prior_tag','record','mac'} or type(packet['version']) is not int or packet['version']!=1:
        raise ValueError('packet shape refused')
    if not all(_hex(packet[k]) for k in ('previous','prior_tag','mac')):
        raise ValueError('packet anchor refused')
    r=packet['record']
    if type(r) is not dict or 'tag' not in r:raise ValueError('packet record refused')
    r=authenticate(r,key,expected_tag=r['tag'])
    if not hmac.compare_digest(packet['mac'],_mac(key,packet['previous'],packet['prior_tag'],r)):
        raise ValueError('packet authentication refused')
    return packet

def export_checkpoint(journal,key,*,prior,expected_receipt,authorized=False):
    if authorized is not True:raise PermissionError('explicit detached export required')
    if not _hex(expected_receipt) or (prior is None)!=(expected_receipt==ZERO):
        raise ValueError('independent prior custody anchor required')
    prior_tag=ZERO if prior is None else authenticate(prior,key,expected_tag=prior.get('tag') if type(prior) is dict else None)['tag']
    record=issue_checkpoint(journal,key,prior=prior,expected_tag=None if prior is None else prior_tag,
                            initialize=prior is None,authorized=True)
    packet=dict(version=1,previous=expected_receipt,prior_tag=prior_tag,record=record,
                mac=_mac(key,expected_receipt,prior_tag,record))
    raw=json.dumps(packet,sort_keys=True,separators=(',',':')).encode('ascii')
    decode_packet(raw,key)
    return raw

def import_checkpoint(store,raw,*,expected_receipt,authorized=False):
    """Accept only the exact externally supplied expected receipt, transactionally."""
    if authorized is not True:raise PermissionError('explicit detached import required')
    if type(store) is not WitnessStore or not _hex(expected_receipt):
        raise ValueError('independent custody anchor required')
    packet=decode_packet(raw,store._witness)
    if not hmac.compare_digest(packet['previous'],expected_receipt):
        raise ValueError('packet prior receipt mismatch')
    record=packet['record']
    if record['stream']!=store.stream:raise ValueError('custody stream mismatch')
    _no_sidecars(store.path,rollback_recovery=True)
    with store.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        seq,tip,prior=store._scan(db)
        if not hmac.compare_digest(tip,expected_receipt):
            raise ValueError('custody compare-and-swap refused')
        if prior is None:
            if packet['prior_tag']!=ZERO:raise ValueError('initial prior tag refused')
        else:
            if packet['prior_tag']!=prior['tag'] or any(record[k]!=prior[k] for k in BINDING):
                raise ValueError('detached predecessor mismatch')
            if record['tag']==prior['tag']:
                return dict(sequence=seq,receipt=tip,record=prior,advanced=False,
                            exporter_attestation=True,source_chain_independently_verified=False)
            if record['events']<=prior['events']:raise ValueError('detached rollback or divergence refused')
        if seq>=MAX_PUBLICATIONS:raise ValueError('custody capacity reached')
        receipt=_receipt(store._key,store.stream,seq+1,tip,record)
        db.execute('INSERT INTO publications VALUES(?,?,?,?)',(seq+1,json.dumps(record,sort_keys=True,separators=(',',':')),tip,receipt))
        db.execute('UPDATE custody SET seq=?,receipt=? WHERE singleton=1',(seq+1,receipt))
        if store._scan(db)!=(seq+1,receipt,record):raise ValueError('detached readback refused')
    return dict(sequence=seq+1,receipt=receipt,record=record,advanced=True,
                exporter_attestation=True,source_chain_independently_verified=False)
