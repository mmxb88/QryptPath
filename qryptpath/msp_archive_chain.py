"""Authenticated archive catalog, not a journal rotation or freshness witness."""
import hmac
import json
import re

MAX_SEGMENTS=1024
MAX_EVENTS=100000
ZERO='0'*64
HEX64=re.compile(r'[0-9a-f]{64}\Z')
FIELDS=('ordinal','first','last','events','head','archive_sha256','previous','tag')


def _hex(value):
    return type(value) is str and HEX64.fullmatch(value) is not None


def _context(key,stream):
    if type(key) is not bytes or len(key)!=32 or not _hex(stream) or stream==ZERO:
        raise ValueError('catalog context refused')
    return hmac.digest(key,b'QryptPath archive catalog v1','sha256')


def _tag(key,stream,entry):
    data=['QryptPath archive catalog v1',stream]+[entry[k] for k in FIELDS[:-1]]
    return hmac.digest(key,json.dumps(data,separators=(',',':')).encode('ascii'),'sha256').hex()


def verify_chain(entries,key,stream,*,expected_segments,expected_tip):
    """Expected tip and count must come from a separately trusted checkpoint."""
    mac_key=_context(key,stream)
    if type(entries) is not list or type(expected_segments) is not int or not 0<=expected_segments<=MAX_SEGMENTS or len(entries)!=expected_segments or not _hex(expected_tip):
        raise ValueError('catalog anchor or length refused')
    previous=ZERO
    total=0
    seen_heads=set()
    seen_files=set()
    for ordinal,entry in enumerate(entries,1):
        if type(entry) is not dict or set(entry)!=set(FIELDS):
            raise ValueError('catalog entry refused')
        if any(type(entry[k]) is not int for k in FIELDS[:4]):
            raise ValueError('catalog range refused')
        count=entry['events']
        if not 1<=count<=MAX_EVENTS or (entry['ordinal'],entry['first'],entry['last'])!=(ordinal,total+1,total+count):
            raise ValueError('catalog range refused')
        if any(not _hex(entry[k]) for k in FIELDS[4:]) or entry['head']==ZERO or entry['archive_sha256']==ZERO:
            raise ValueError('catalog digest refused')
        if entry['previous']!=previous or entry['head'] in seen_heads or entry['archive_sha256'] in seen_files:
            raise ValueError('catalog succession or duplicate refused')
        if not hmac.compare_digest(_tag(mac_key,stream,entry),entry['tag']):
            raise ValueError('catalog authentication refused')
        seen_heads.add(entry['head'])
        seen_files.add(entry['archive_sha256'])
        previous=entry['tag']
        total+=count
    if not hmac.compare_digest(previous,expected_tip):
        raise ValueError('catalog tip mismatch')
    return dict(segments=len(entries),events=total,tip=previous,external_freshness_verified=False)


def extend_chain(entries,key,stream,*,expected_segments,expected_tip,events,head,archive_sha256,authorized=False):
    """Catalog metadata only: caller must first independently verify archive bytes."""
    if authorized is not True:
        raise PermissionError('explicit catalog authorization required')
    old=verify_chain(entries,key,stream,expected_segments=expected_segments,expected_tip=expected_tip)
    if len(entries)>=MAX_SEGMENTS:
        raise ValueError('catalog capacity reached')
    if type(events) is not int or not 1<=events<=MAX_EVENTS or not _hex(head) or not _hex(archive_sha256):
        raise ValueError('archive metadata refused')
    entry=dict(ordinal=len(entries)+1,first=old['events']+1,last=old['events']+events,
               events=events,head=head,archive_sha256=archive_sha256,previous=old['tip'])
    entry['tag']=_tag(_context(key,stream),stream,entry)
    result=[dict(e) for e in entries]+[entry]
    verify_chain(result,key,stream,expected_segments=len(result),expected_tip=entry['tag'])
    return result
