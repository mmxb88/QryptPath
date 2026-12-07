"""Cold recovery of second-generation retirement, without successor activation.

Reconstruct only the internal authority from the authenticated legacy
retirement and committed physical claim. The operator must independently
retain both physical identities, the mixed catalog anchors, generation IDs
and the selected sealed successor digest. Return a retirement proof, never
a writable journal. This path is deliberately limited to generation two.
"""
import hmac
from .msp_audit_activation import ActiveJournal,_identity,_tag
from .msp_audit_retirement import RETIRED_SCHEMA,_verify_retired,_mac,TRIGGERS
from .msp_active_audit_retirement import retire_active_generation
from .msp_audit_successor import seal,key_check
from .msp_mixed_audit_successor import mixed_context
from .msp_mixed_archive_catalog import _fields
from .msp_archive_admission import _no_sidecars,fingerprint
from .msp_audit_archive import ordinary,parent_check
from .msp_service_audit import AuditJournal
from .msp_encrypted_workspace import driver

def recover_second_retirement(legacy,source,successor,new_key,entries,archives,catalog_key,stream,*,
        expected_segments,expected_tip,generation_ids,successor_id,expected_legacy_identity,
        expected_active_identity,expected_successor_sha256,authorized=False):
    if authorized is not True:raise PermissionError('explicit cold retirement recovery required')
    if expected_segments!=2:raise ValueError('second generation recovery only')
    fields=mixed_context(entries,archives,catalog_key,stream,expected_segments=expected_segments,
        expected_tip=expected_tip,generation_ids=generation_ids,successor_id=successor_id)
    key_check(new_key,catalog_key,archives)
    oldpath,src,dst=map(ordinary,(legacy,source,successor))
    for p in (oldpath,src,dst):parent_check(p)
    if len({oldpath,src,dst})!=3:raise ValueError('distinct recovery files required')
    if _identity(oldpath)!=expected_legacy_identity or _identity(src)!=expected_active_identity:
        raise ValueError('independent recovery identity mismatch')
    if type(expected_successor_sha256) is not str or not hmac.compare_digest(fingerprint(dst),expected_successor_sha256):
        raise ValueError('independent sealed candidate digest mismatch')
    j=_second_authority(oldpath,src,entries,archives,stream,generation_ids,expected_legacy_identity,expected_active_identity)
    proof=retire_active_generation(j,dst,new_key,entries,archives,catalog_key,stream,
        expected_segments=expected_segments,expected_tip=expected_tip,
        generation_ids=generation_ids,successor_id=successor_id,authorized=True)
    if proof['successor_sha256']!=expected_successor_sha256:
        raise ValueError('recovered candidate differs from retained digest')
    return dict(proof,cold_recovery=True,live_writer_returned=False)

def _second_authority(oldpath,src,entries,archives,stream,generation_ids,expected_legacy_identity,expected_active_identity):
    if len(entries)!=2 or len(archives)!=2 or len(generation_ids)!=1:
        raise ValueError('second generation authority only')
    if _identity(oldpath)!=expected_legacy_identity or _identity(src)!=expected_active_identity:
        raise ValueError('independent recovery identity mismatch')
    _no_sidecars(oldpath)
    oldkey=archives[0][1];sourcekey=archives[1][1]
    sourcefields=_fields(entries[:1],stream,generation_ids[0])
    genesis=seal(sourcekey,sourcefields)[1].hex()
    count,head=entries[0]['events'],entries[0]['head']
    old=AuditJournal.__new__(AuditJournal)
    old.path=oldpath;old._key=oldkey;old._driver=driver()
    old._mac_key=hmac.digest(oldkey,b'QryptPath MSP service audit v1','sha256')
    with old.connection() as db:
        db.execute('BEGIN')
        if db.execute('PRAGMA user_version').fetchone()!=(RETIRED_SCHEMA,):
            raise ValueError('legacy retired authority required')
        rows=db.execute('SELECT digest FROM retirement WHERE singleton=1').fetchall()
        if len(rows)!=1 or type(rows[0][0]) is not str:raise ValueError('legacy retirement digest refused')
        digest=rows[0][0]
        _verify_retired(db,old,sourcefields,count,head,genesis,digest)
        claim=_tag(oldkey,b' authority',sourcefields,genesis,digest,expected_active_identity)
        if db.execute('SELECT singleton,identity,mac FROM activation_claim LIMIT 2').fetchall()!=[(1,expected_active_identity,claim)]:
            raise ValueError('legacy committed physical claim refused')
    def authority():
        if _identity(oldpath)!=expected_legacy_identity:raise ValueError('legacy authority identity refused')
        with old.connection() as db:
            db.execute('BEGIN')
            if db.execute('PRAGMA user_version').fetchone()!=(RETIRED_SCHEMA,):
                raise ValueError('legacy authority schema refused')
            if db.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,count,bytes.fromhex(head))]:
                raise ValueError('legacy authority head refused')
            if db.execute('SELECT singleton,successor_id,genesis,digest,mac FROM retirement LIMIT 2').fetchall()!=[(1,sourcefields[-1],genesis,digest,_mac(oldkey,sourcefields,count,head,genesis,digest))]:
                raise ValueError('legacy authority seal refused')
            if dict(db.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'"))!=TRIGGERS:
                raise ValueError('legacy authority fences refused')
            if db.execute('SELECT singleton,identity,mac FROM activation_claim LIMIT 2').fetchall()!=[(1,expected_active_identity,claim)]:
                raise ValueError('legacy physical claim refused')
    # Only now is the source's physical claim authenticated. The native
    # retirement helper can recover an ordinary bounded DELETE journal.
    return ActiveJournal(src,sourcekey,sourcefields,genesis,digest,expected_active_identity,authority=authority)

