"""Third-generation activation with durable physical claim and cold reopening.

Offline trusted operator, independent catalog/identity/digest anchors.
Never retires a live predecessor implicitly. The committed retired source
authorizes exactly one physical successor, even after an interrupted activation.
This path admits generation three only; no general rotation orchestration.
"""
import hmac
from .msp_audit_activation import ActiveJournal,ACTIVE,_identity,_tag
from .msp_audit_successor import Prepared,SCHEMA as SEALED,seal,key_check,FIELDS
from .msp_active_audit_retirement import RetiredInspector,RETIRED_ACTIVE
from .msp_cold_audit_retirement import _second_authority
from .msp_mixed_audit_successor import mixed_context
from .msp_archive_chain import HEX64,ZERO
from .msp_archive_admission import fingerprint,_fingerprint,_no_sidecars
from .msp_audit_archive import ordinary,parent_check

def activate_third_generation(legacy,source,successor,new_key,entries,archives,catalog_key,stream,*,
        expected_segments,expected_tip,generation_ids,successor_id,expected_legacy_identity,
        expected_active_identity,expected_successor_identity,expected_successor_sha256,authorized=False,reopen_only=False):
    if authorized is not True:raise PermissionError('explicit third generation activation required')
    if type(reopen_only) is not bool:raise ValueError('explicit reopen policy required')
    if expected_segments!=2:raise ValueError('third generation activation only')
    fields=mixed_context(entries,archives,catalog_key,stream,expected_segments=expected_segments,
        expected_tip=expected_tip,generation_ids=generation_ids,successor_id=successor_id)
    key_check(new_key,catalog_key,archives)
    oldpath,src,dst=map(ordinary,(legacy,source,successor))
    for p in (oldpath,src,dst):parent_check(p)
    if len({oldpath,src,dst})!=3:raise ValueError('distinct activation files required')
    identity=_identity(dst)
    if identity!=expected_successor_identity:raise ValueError('independent successor identity refused')
    digest=expected_successor_sha256
    if type(digest) is not str or not HEX64.fullmatch(digest) or digest==ZERO:
        raise ValueError('independent sealed digest required')
    source_journal=_second_authority(oldpath,src,entries,archives,stream,generation_ids,
                                    expected_legacy_identity,expected_active_identity)
    _no_sidecars(src,rollback_recovery=True)
    mac,seed=seal(new_key,fields)
    genesis=seed.hex()
    count,head=entries[-1]['events'],entries[-1]['head']
    inspector=RetiredInspector(source_journal,fields,count,head,genesis,digest)
    claim=_tag(source_journal._key,b' active authority',fields,genesis,digest,identity)
    with source_journal.connection() as old:
        old.execute('BEGIN' if reopen_only else 'BEGIN IMMEDIATE')
        # Full source history, original activation authority, retirement
        # winner and all fences are verified before any claim can be created.
        inspector.verify(old)
        if not reopen_only:
            old.execute('CREATE TABLE IF NOT EXISTS activation_claim(singleton INTEGER PRIMARY KEY CHECK(singleton=1),identity TEXT NOT NULL,mac BLOB NOT NULL)')
        rows=old.execute('SELECT singleton,identity,mac FROM activation_claim LIMIT 2').fetchall()
        if not rows:
            if reopen_only:raise ValueError('existing activation claim required')
            if not hmac.compare_digest(fingerprint(dst),digest):
                raise ValueError('selected sealed bytes required')
            Prepared(dst,new_key).verify(fields)
            if _identity(dst)!=identity or not hmac.compare_digest(fingerprint(dst),digest):
                raise ValueError('successor changed during claim')
            old.execute('INSERT INTO activation_claim VALUES(1,?,?)',(identity,claim))
        elif rows!=[(1,identity,claim)]:
            raise ValueError('third generation physical claim refused')
    _no_sidecars(src)
    # A committed physical claim permits native rollback recovery, never
    # manual deletion. The normal append path checks authority on each scan.
    _no_sidecars(dst,rollback_recovery=True)
    def authority():
        if _identity(src)!=expected_active_identity:raise ValueError('retired source identity refused')
        with source_journal.connection() as old:
            old.execute('BEGIN')
            inspector._check(old)
            if old.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,count,bytes.fromhex(head))]:
                raise ValueError('retired source head refused')
            if old.execute('SELECT singleton,identity,mac FROM activation_claim LIMIT 2').fetchall()!=[(1,identity,claim)]:
                raise ValueError('third generation physical claim refused')
    active=ActiveJournal(dst,new_key,fields,genesis,digest,identity,authority=authority)
    with active.connection() as db:
        db.execute('BEGIN' if reopen_only else 'BEGIN IMMEDIATE')
        version=db.execute('PRAGMA user_version').fetchone()
        if version==(SEALED,):
            if reopen_only:raise ValueError('already active journal required')
            if _identity(dst)!=identity or not hmac.compare_digest(_fingerprint(dst,rollback_recovery=True),digest):
                raise ValueError('selected sealed bytes required')
            if db.execute('SELECT singleton,'+','.join(FIELDS)+',mac FROM predecessor LIMIT 2').fetchall()!=[(1,*fields,mac)] or db.execute('SELECT singleton,seq,mac FROM head LIMIT 2').fetchall()!=[(1,0,seed)] or db.execute('SELECT COUNT(*) FROM audit').fetchone()!=(0,):
                raise ValueError('sealed successor changed')
            db.execute('CREATE TABLE activation(singleton INTEGER PRIMARY KEY CHECK(singleton=1),digest TEXT NOT NULL,identity TEXT NOT NULL,mac BLOB NOT NULL)')
            db.execute('INSERT INTO activation VALUES(1,?,?,?)',(digest,identity,active._activation))
            db.execute(f'PRAGMA user_version={ACTIVE}')
        elif version!=(ACTIVE,):
            raise ValueError('third generation schema refused')
        active._scan(db)
    _no_sidecars(dst)
    active.verify()
    return active
