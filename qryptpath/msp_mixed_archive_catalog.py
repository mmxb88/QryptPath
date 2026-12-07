"""Mixed legacy/active archive catalog verification with prefix continuity.

The first segment must use legacy schema 202. Each subsequent segment must
use schema 207 and bind the exact authenticated catalog prefix, including
the preceding archive bytes, head and cumulative event count. Expected
catalog tip/count and generation IDs must be independently retained.
No live retirement, activation, deletion or external freshness claim.
"""
import hmac
from .msp_archive_chain import verify_chain,extend_chain,HEX64,ZERO
from .msp_archive_admission import verified_archive,distinct_catalog_key
from .msp_active_audit_archive import ActiveArchive

def _descriptor(d):
    if type(d) not in (tuple,list) or len(d)!=3:
        raise ValueError('archive descriptor refused')
    return tuple(d)

def _generation_ids(ids,count):
    if type(ids) not in (tuple,list) or len(ids)!=max(0,count-1):
        raise ValueError('independent generation IDs required')
    if any(type(x) is not str or not HEX64.fullmatch(x) or x==ZERO for x in ids) or len(set(ids))!=len(ids):
        raise ValueError('generation ID refused')

def _fields(prefix,stream,generation_id):
    last=prefix[-1]
    return (stream,len(prefix)+1,last['last'],last['head'],last['tag'],
            last['archive_sha256'],generation_id)

def _verify_one(entry,descriptor,key,stream,prefix,generation_id):
    path,sk,ak=_descriptor(descriptor)
    distinct_catalog_key(key,sk,ak)
    if not prefix:
        proof=verified_archive(path,sk,ak,expected_count=entry['events'],expected_head=entry['head'])
    else:
        proof=ActiveArchive(path,sk,ak).verify(expected_fields=_fields(prefix,stream,generation_id),
                 expected_count=entry['events'],expected_head=entry['head'])
        if proof['cumulative_events']!=entry['last']:
            raise ValueError('archive cumulative range mismatch')
    if not hmac.compare_digest(proof['archive_sha256'],entry['archive_sha256']):
        raise ValueError('archive byte digest mismatch')

def verify_mixed(entries,archives,key,stream,*,expected_segments,expected_tip,generation_ids):
    proof=verify_chain(entries,key,stream,expected_segments=expected_segments,expected_tip=expected_tip)
    if type(archives) not in (tuple,list) or len(archives)!=len(entries):
        raise ValueError('physical archive count mismatch')
    _generation_ids(generation_ids,len(entries))
    # The prefix is already authenticated against the independently supplied
    # final tip. Each active archive must match the derived prefix exactly.
    keys={key}
    for i,(entry,descriptor) in enumerate(zip(entries,archives)):
        path,sk,ak=_descriptor(descriptor)
        distinct_catalog_key(key,sk,ak)
        if sk in keys or ak in keys:raise ValueError('cross-generation key reuse refused')
        keys.update((sk,ak))
        _verify_one(entry,(path,sk,ak),key,stream,entries[:i],
                    generation_ids[i-1] if i else None)
    return dict(proof,physical_archives_verified=len(entries),
                archived_prefix_continuity_verified=bool(entries),
                active_links_verified=max(0,len(entries)-1),live_continuity_verified=False)

def admit_active_archive(entries,archives,candidate,key,stream,*,expected_segments,
                         expected_tip,generation_ids,successor_id,
                         expected_count,expected_head,authorized=False):
    if authorized is not True:raise PermissionError('explicit active archive admission required')
    verify_mixed(entries,archives,key,stream,expected_segments=expected_segments,
                 expected_tip=expected_tip,generation_ids=generation_ids)
    if not entries:raise ValueError('legacy predecessor required')
    _generation_ids([*generation_ids,successor_id],len(entries)+1)
    path,sk,ak=_descriptor(candidate)
    distinct_catalog_key(key,sk,ak)
    old_keys={k for _,a,b in archives for k in (a,b)}
    if sk in old_keys or ak in old_keys:raise ValueError('cross-generation key reuse refused')
    proof=ActiveArchive(path,sk,ak).verify(expected_fields=_fields(entries,stream,successor_id),
                  expected_count=expected_count,expected_head=expected_head)
    if proof['cumulative_events']!=entries[-1]['last']+expected_count:
        raise ValueError('archive cumulative range mismatch')
    return extend_chain(entries,key,stream,expected_segments=expected_segments,expected_tip=expected_tip,
               events=proof['events'],head=proof['head'],archive_sha256=proof['archive_sha256'],authorized=True)
