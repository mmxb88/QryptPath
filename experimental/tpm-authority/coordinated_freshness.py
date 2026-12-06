"""R10.5b: explicit coordinated checkpoint recovery, simulator laboratory only.
All access through this wrapper, private directory, trusted exclusive writer.
No application mutation admission, physical power loss or full rollback guarantee.
"""
import fcntl
import hmac
import json
import os
import stat
import tempfile
from contextlib import closing, contextmanager
from pathlib import Path
from anchored_freshness import AnchoredReader
from external_freshness import Checkpoint
from tpm_sim_anchor import canonical, chain

class CoordinatedAuthority(AnchoredReader):
    def __init__(self, store, anchor, *, journal_key):
        super().__init__(store, anchor)
        if (type(journal_key) is not bytes or len(journal_key)!=32
                or journal_key==anchor._journal_key):
            raise ValueError('independent journal key required')
        self.key=journal_key
        self.intent=Path(str(store.path)+'.coord-intent')
        self.lock=Path(str(store.path)+'.coord-lock')
        paths=[store.path,self.intent,self.lock,anchor.path,anchor.intent,anchor.lock]
        if len({p.resolve() for p in paths})!=len(paths) or store.path.parent.resolve()!=anchor.path.parent.resolve():
            raise PermissionError('distinct paths in private directory required')

    @contextmanager
    def _locked(self):
        fd=os.open(self.lock,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        try:
            s=os.fstat(fd)
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600:
                raise PermissionError('unsafe coordination lock')
            fcntl.flock(fd,fcntl.LOCK_EX)
            yield
        finally: os.close(fd)

    def _sync(self):
        fd=os.open(self.intent.parent,os.O_RDONLY|os.O_DIRECTORY)
        try: os.fsync(fd)
        finally: os.close(fd)

    def _pending(self):
        return os.path.lexists(self.intent)

    def _tag(self,body):
        return hmac.digest(self.key,b'QryptPath R10.5b coordination\0'+canonical(body),'sha256').hex()

    def _prepare(self,rows,digest):
        body=[self.store.identity,rows,digest]
        raw=canonical([body,self._tag(body)])
        if self._pending() or len(raw)>32768:
            raise PermissionError('pending or oversized intent')
        with tempfile.NamedTemporaryFile(dir=self.intent.parent,delete=False) as f:
            temp=Path(f.name)
            try:
                f.write(raw); f.flush(); os.fsync(f.fileno())
                os.link(temp,self.intent); temp.unlink(); self._sync()
            finally: temp.unlink(missing_ok=True)

    def _load(self):
        fd=os.open(self.intent,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            s=os.fstat(f.fileno())
            if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=os.geteuid() or stat.S_IMODE(s.st_mode)!=0o600:
                raise PermissionError('unsafe coordination intent')
            raw=f.read(32769)
        try:
            if len(raw)>32768: raise ValueError('oversize')
            obj=json.loads(raw)
            if type(obj) is not list or len(obj)!=2 or canonical(obj)!=raw: raise ValueError('encoding')
            body,tag=obj
            if type(body) is not list or len(body)!=3 or body[0]!=self.store.identity: raise ValueError('identity')
            if type(tag) is not str or not hmac.compare_digest(tag,self._tag(body)): raise ValueError('tag')
            _,rows,digest=body
            if type(rows) is not list or not 1<=len(rows)<256: raise ValueError('history')
            for n,d in enumerate(rows+[digest]):
                Checkpoint(self.store.identity,n,d)
                if n and d== (rows+[digest])[n-1]: raise ValueError('unchanged digest')
        except (ValueError,TypeError,UnicodeError,RecursionError) as exc:
            raise PermissionError('invalid coordination intent') from exc
        return rows,digest

    def _clear(self):
        self.intent.unlink(); self._sync()

    def _rows(self,db):
        self.store._latest(db)
        return [r[0] for r in db.execute('SELECT digest FROM history ORDER BY sequence LIMIT 257')]

    def _checkpoint(self,rows):
        return Checkpoint(self.store.identity,len(rows)-1,rows[-1])

    def _insert(self,db,target):
        db.execute('INSERT INTO history VALUES (?,?,?)',(target.sequence,target.identity,target.history_digest))

    def read_latest(self,identity):
        with self._locked():
            if self._pending(): raise PermissionError('explicit coordination recovery required')
            return super().read_latest(identity)

    def advance(self,expected,successor):
        if type(expected) is not Checkpoint or type(successor) is not Checkpoint:
            raise ValueError('exact checkpoints required')
        if (expected.identity!=self.store.identity or successor.identity!=expected.identity
                or successor.sequence!=expected.sequence+1 or successor.history_digest==expected.history_digest):
            raise PermissionError('invalid successor')
        with self._locked():
            if self._pending(): raise PermissionError('explicit coordination recovery required')
            with closing(self.store._connect('rw')) as db:
                db.execute('BEGIN IMMEDIATE')
                rows=self._rows(db)
                with self.anchor.locked():
                    anchored,_=self.anchor.validate()
                if rows!=anchored or self._checkpoint(rows)!=expected:
                    raise PermissionError('predecessor mismatch')
                self._prepare(rows,successor.history_digest)
                target=(successor.sequence,successor.history_digest)
                if self.anchor.advance(expected.identity,(expected.sequence,expected.history_digest),target[1])!=target:
                    raise PermissionError('uncertain anchor advancement')
                with self.anchor.locked():
                    if self.anchor.validate()[0]!=rows+[target[1]]:
                        raise PermissionError('anchor successor mismatch')
                self._insert(db,successor)
                if self._rows(db)!=rows+[target[1]]: raise PermissionError('SQLite successor mismatch')
                db.commit()
            self._clear()
            return successor

    def recover(self,*,expected):
        """Operator supplies independently recorded predecessor; never extends NV."""
        if type(expected) is not Checkpoint: raise ValueError('predecessor required')
        with self._locked():
            old,digest=self._load()
            new=old+[digest]
            if expected!=self._checkpoint(old): raise PermissionError('operator predecessor mismatch')
            with closing(self.store._connect('rw')) as db:
                db.execute('BEGIN IMMEDIATE')
                rows=self._rows(db)
                if rows not in (old,new): raise PermissionError('unrelated SQLite history')
                if self.anchor._pending():
                    with self.anchor.locked():
                        history,inner=self.anchor._load_intent()
                        if history!=old or inner!=digest: raise PermissionError('inner intent mismatch')
                        if rows==new and not hmac.compare_digest(self.anchor.nv.read(),chain(expected.identity,new)):
                            raise PermissionError('SQLite ahead of NV')
                    self.anchor.recover(expected.identity,expected=(expected.sequence,expected.history_digest))
                with self.anchor.locked():
                    anchored,_=self.anchor.validate()
                if anchored==old and rows==old:
                    outcome='not_committed'
                elif anchored==new:
                    if rows==old: self._insert(db,self._checkpoint(new))
                    outcome='committed'
                else: raise PermissionError('ambiguous coordination state')
                if self._rows(db)!=anchored: raise PermissionError('recovery mismatch')
                db.commit()
            self._clear()
            return outcome,self._checkpoint(anchored)
