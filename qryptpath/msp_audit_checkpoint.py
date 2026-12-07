"""Independent authenticated checkpoint for one activated audit generation.

The witness key, latest checkpoint record and its expected tag must be kept
outside the rollback domain of the audited directory. This module does not
provide remote storage, a monotonic counter, or automatic checkpoint delivery.
A caller supplying an older authentic witness can defeat freshness. Events
after the latest independent witness remain vulnerable to rollback.
"""
import hmac
import json
from .msp_audit_activation import ActiveJournal
from .msp_archive_chain import HEX64,ZERO
from .msp_service_audit import MAX_EVENTS

DOMAIN=b'QryptPath independent audit checkpoint v1'
FIELDS=('stream','ordinal','catalog_tip','successor_id','genesis','prior_events',
        'events','head')
MAX_PRIOR=1024*MAX_EVENTS

def _hex(value):
    return type(value) is str and HEX64.fullmatch(value) is not None

def _key(key,journal):
    if type(journal) is not ActiveJournal or type(key) is not bytes or len(key)!=32 or hmac.compare_digest(key,journal._key):
        raise ValueError('independent checkpoint key and active journal required')
    # Caller must also ensure separation from the archive, catalog, registry,
    # predecessor and all other keys, and custody outside the audited host.

def _tag(key,record):
    raw=json.dumps([1,*[record[k] for k in FIELDS]],separators=(',',':')).encode('ascii')
    return hmac.digest(hmac.digest(key,DOMAIN,'sha256'),raw,'sha256').hex()

def authenticate(record,key,*,expected_tag):
    """Authenticate externally supplied latest witness, not local freshness."""
    if type(key) is not bytes or len(key)!=32 or type(record) is not dict or set(record)!=set(FIELDS)|{'tag'} or not _hex(expected_tag):
        raise ValueError('checkpoint context refused')
    if any(not _hex(record[k]) or record[k]==ZERO for k in ('stream','catalog_tip','successor_id','genesis','head','tag')):
        raise ValueError('checkpoint digest refused')
    if type(record['ordinal']) is not int or not 2<=record['ordinal']<=1025 or type(record['prior_events']) is not int or not 1<=record['prior_events']<=MAX_PRIOR or type(record['events']) is not int or not 0<=record['events']<=MAX_EVENTS:
        raise ValueError('checkpoint range refused')
    if not hmac.compare_digest(record['tag'],expected_tag) or not hmac.compare_digest(record['tag'],_tag(key,record)):
        raise ValueError('checkpoint authentication refused')
    if record['events']==0 and record['head']!=record['genesis']:
        raise ValueError('checkpoint genesis refused')
    return dict(record)

def _binding(j):
    fields=j._fields
    return dict(stream=fields[0],ordinal=fields[1],catalog_tip=fields[4],
                successor_id=fields[-1],genesis=j._seed.hex(),prior_events=fields[2])

def _scan(j,db):
    if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)] or db.execute('PRAGMA cipher_integrity_check').fetchall()!=[]:
        raise ValueError('checkpoint database integrity refused')
    return j._scan(db)

def _prefix(j,db,record,count,head):
    if any(record[k]!=v for k,v in _binding(j).items()):
        raise ValueError('checkpoint generation mismatch')
    n=record['events']
    if count<n:
        raise ValueError('checkpoint rollback refused')
    if n==0:
        prefix=j._seed
    elif n==count:
        prefix=head
    else:
        row=db.execute('SELECT mac FROM audit WHERE seq=?',(n,)).fetchone()
        if not row or type(row[0]) is not bytes:
            raise ValueError('checkpoint prefix missing')
        prefix=row[0]
    if not hmac.compare_digest(prefix.hex(),record['head']):
        raise ValueError('checkpoint history divergence refused')

def verify_checkpoint(journal,key,record,*,expected_tag,require_exact=False):
    """Verify an independently retained floor; optionally require exact head."""
    _key(key,journal)
    if type(require_exact) is not bool:raise ValueError('explicit checkpoint mode required')
    trusted=authenticate(record,key,expected_tag=expected_tag)
    with journal.connection() as db:
        db.execute('BEGIN')
        count,pending,head=_scan(journal,db)
        _prefix(journal,db,trusted,count,head)
        if require_exact and count!=trusted['events']:
            raise ValueError('checkpoint exact head required')
    return dict(valid=True,checkpoint_events=trusted['events'],events=count,
                uncheckpointed_events=count-trusted['events'],
                cumulative_events=trusted['prior_events']+count,
                unresolved_intents=len(pending),head=head.hex(),
                external_freshness_verified=False)

def issue_checkpoint(journal,key,*,prior=None,expected_tag=None,initialize=False,authorized=False):
    """Create a record for independent custody; never publish or overwrite it.

    Initial enrollment is explicit. Subsequent issuance must authenticate
    the independently held latest witness and prove its prefix under the
    same read transaction. An external custodian must serialize publication.
    """
    if authorized is not True:raise PermissionError('explicit checkpoint issuance required')
    _key(key,journal)
    if initialize is True:
        if prior is not None or expected_tag is not None:
            raise ValueError('initial checkpoint cannot replace a witness')
        trusted=None
    elif initialize is False and prior is not None:
        trusted=authenticate(prior,key,expected_tag=expected_tag)
    else:
        raise ValueError('independent prior checkpoint required')
    with journal.connection() as db:
        db.execute('BEGIN')
        count,pending,head=_scan(journal,db)
        if trusted is not None:
            _prefix(journal,db,trusted,count,head)
        if pending:
            raise ValueError('unresolved audit intents refused for issuance')
        record=dict(_binding(journal),events=count,head=head.hex())
        record['tag']=_tag(key,record)
        return authenticate(record,key,expected_tag=record['tag'])
