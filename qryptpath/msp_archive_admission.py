"""Offline physical archive admission, separate from live rotation.

Caller controls an exclusive private directory and independently retained anchors.
No database is deleted, renamed or activated. Not an external freshness witness.
"""
import hashlib
import hmac
import os
import stat
from .msp_audit_archive import Archive,ordinary,parent_check,key_pair
from .msp_archive_chain import extend_chain,verify_chain

MAX_ARCHIVE_BYTES=128*1024*1024

def _handle_identity(f):
    if os.name=='nt':
        # Compare identical native information classes on every open handle.
        # Do not mix CRT fstat with path stat (different file ID representations).
        import ctypes
        import msvcrt
        from ctypes import wintypes
        class FileIdInfo(ctypes.Structure):
            _fields_=[('volume',ctypes.c_uint64),('identifier',ctypes.c_ubyte*16)]
        class BasicInfo(ctypes.Structure):
            _fields_=[('creation',ctypes.c_int64),('access',ctypes.c_int64),
                      ('write',ctypes.c_int64),('change',ctypes.c_int64),
                      ('attributes',wintypes.DWORD)]
        class StandardInfo(ctypes.Structure):
            _fields_=[('allocation',ctypes.c_int64),('size',ctypes.c_int64),
                      ('links',wintypes.DWORD),('delete_pending',ctypes.c_ubyte),
                      ('directory',ctypes.c_ubyte)]
        api=ctypes.WinDLL('kernel32.dll',use_last_error=True,winmode=0x800)
        get=api.GetFileInformationByHandleEx
        get.argtypes=[wintypes.HANDLE,ctypes.c_int,ctypes.c_void_p,wintypes.DWORD]
        get.restype=wintypes.BOOL
        handle=msvcrt.get_osfhandle(f.fileno())
        info,basic,standard=FileIdInfo(),BasicInfo(),StandardInfo()
        for kind,record in ((18,info),(0,basic),(1,standard)):
            if not get(handle,kind,ctypes.byref(record),ctypes.sizeof(record)):
                raise ValueError('native archive identity unavailable')
        if standard.directory or standard.delete_pending or standard.links!=1 or basic.attributes&0x400:
            raise ValueError('ordinary single-link archive handle required')
        identifier=bytes(info.identifier)
        if not any(identifier):
            raise ValueError('native archive identity unavailable')
        return (info.volume,identifier),standard.size,basic.write,basic.change
    st=os.fstat(f.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
        raise ValueError('ordinary single-link archive handle required')
    return (st.st_dev,st.st_ino),st.st_size,st.st_mtime_ns,st.st_ctime_ns

def _no_sidecars(p,*,rollback_recovery=False):
    for suffix in ('-journal','-wal','-shm'):
        side=str(p)+suffix
        if os.path.lexists(side):
            if suffix!='-journal' or rollback_recovery is not True:
                raise ValueError('archive sidecar refused')
            # Only the already-claimed successor recovery path may use this.
            # SQLCipher, not this code, owns recovery and removal of the journal.
            q=ordinary(side)
            parent_check(q)
            if q.stat().st_size>MAX_ARCHIVE_BYTES*2:
                raise ValueError('rollback journal size refused')

def fingerprint(path):
    return _fingerprint(path)

def _fingerprint(path,*,rollback_recovery=False):
    p=ordinary(path)
    parent_check(p)
    _no_sidecars(p,rollback_recovery=rollback_recovery)
    with p.open('rb') as f:
        start=_handle_identity(f)
        if not 0<start[1]<=MAX_ARCHIVE_BYTES:
            raise ValueError('archive size refused')
        digest=hashlib.sha256()
        size=0
        while block:=f.read(1024*1024):
            size+=len(block)
            if size>MAX_ARCHIVE_BYTES:
                raise ValueError('archive size refused')
            digest.update(block)
        end=_handle_identity(f)
        # Reopen the path while the original handle is still alive.
        # Compare homogeneous identities, not path-stat against handle-stat.
        with ordinary(p).open('rb') as current:
            if size!=start[1] or start!=end or end!=_handle_identity(current):
                raise ValueError('archive changed during fingerprint')
        _no_sidecars(p,rollback_recovery=rollback_recovery)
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
