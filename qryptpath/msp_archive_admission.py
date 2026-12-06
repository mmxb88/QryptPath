"""Offline physical archive admission, separate from live rotation.

Caller controls an exclusive private directory and independently retained anchors.
No database is deleted, renamed or activated. Not an external freshness witness.
"""
import hashlib
import hmac
import os
from .msp_audit_archive import Archive,ordinary,parent_check,key_pair
from .msp_archive_chain import extend_chain,verify_chain

MAX_ARCHIVE_BYTES=128*1024*1024

def fingerprint(path):
    p=ordinary(path)
    parent_check(p)
    for suffix in ('-journal','-wal','-shm'):
        if os.path.lexists(str(p)+suffix):
            raise ValueError('archive sidecar refused')
    with p.open('rb') as f:
        start=os.fstat(f.fileno())
        if not 0<start.st_size<=MAX_ARCHIVE_BYTES:
            raise ValueError('archive size refused')
        digest=hashlib.sha256()
        size=0
        while block:=f.read(1024*1024):
            size+=len(block)
            if size>MAX_ARCHIVE_BYTES:
                raise ValueError('archive size refused')
            digest.update(block)
        end=os.fstat(f.fileno())
    current=ordinary(p).stat()
    def identity(s):
        return s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns
    if size!=start.st_size or identity(start)!=identity(end) or identity(end)!=identity(current):
        raise ValueError('archive changed during fingerprint')
    return digest.hexdigest()

def verified_archive(path,source_key,archive_key,*,expected_count,expected_head):
    before=fingerprint(path)
    proof=Archive(path,source_key,archive_key).verify(expected_count=expected_count,expected_head=expected_head)
    after=fingerprint(path)
    if not hmac.compare_digest(before,after):
        raise ValueError('archive changed during verification')
    return dict(events=proof['events'],head=proof['head'],archive_sha256=after)

def distinct_catalog_key(key,source_key,archive_key):
    key_pair(source_key,archive_key)
    if type(key) is not bytes or len(key)!=32 or any(hmac.compare_digest(key,k) for k in (source_key,archive_key)):
        raise ValueError('independent catalog key required')

def verify_physical(entries,archives,key,stream,*,expected_segments,expected_tip):
    """Archives must be ordered triples (path, original audit key, archive key)."""
    result=verify_chain(entries,key,stream,expected_segments=expected_segments,expected_tip=expected_tip)
    if type(archives) not in (list,tuple) or len(archives)!=len(entries):
        raise ValueError('physical archive count mismatch')
    for entry,descriptor in zip(entries,archives):
        if type(descriptor) not in (list,tuple) or len(descriptor)!=3:
            raise ValueError('archive descriptor refused')
        path,sk,ak=descriptor
        distinct_catalog_key(key,sk,ak)
        if not hmac.compare_digest(fingerprint(path),entry['archive_sha256']):
            raise ValueError('archive byte digest mismatch')
        proof=verified_archive(path,sk,ak,expected_count=entry['events'],expected_head=entry['head'])
        if not hmac.compare_digest(proof['archive_sha256'],entry['archive_sha256']):
            raise ValueError('archive byte digest mismatch')
    return dict(result,physical_archives_verified=len(entries),live_continuity_verified=False)

def admit_archive(entries,archives,candidate,key,stream,*,expected_segments,expected_tip,expected_count,expected_head,authorized=False):
    if authorized is not True:
        raise PermissionError('explicit archive admission required')
    verify_physical(entries,archives,key,stream,expected_segments=expected_segments,expected_tip=expected_tip)
    if type(candidate) not in (list,tuple) or len(candidate)!=3:
        raise ValueError('archive descriptor refused')
    path,sk,ak=candidate
    distinct_catalog_key(key,sk,ak)
    proof=verified_archive(path,sk,ak,expected_count=expected_count,expected_head=expected_head)
    return extend_chain(entries,key,stream,expected_segments=expected_segments,expected_tip=expected_tip,authorized=True,**proof)
