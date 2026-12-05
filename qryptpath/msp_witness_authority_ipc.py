"""R6.1: separately owned, authenticated exact-CAS witness over Linux IPC.

Offline provisioning only. Trusted service and ancestor directories required.
This is not non-rollbackable storage: replay of the entire authority remains
outside its protection. No network, remote reset, automatic retry or recovery.
"""
import hashlib
import hmac
import os
import socket
import sqlite3
import stat
import struct
import time
from contextlib import contextmanager
from pathlib import Path

from .msp_root_replay_witness import ReplayWitness, _receipt
from .msp_external_store import _hex
from .msp_sqlite import MAX_REV, encode
from .msp_restore_anchor_ipc import _uid, _socket_path, _send, LIMIT
import json

MAX_SCOPES = 64
DEADLINE = 3.0
SCHEMA = 'CREATE TABLE witness(scope TEXT PRIMARY KEY NOT NULL,counter INTEGER NOT NULL,digest TEXT NOT NULL,tag TEXT NOT NULL)'


def _private(path, *, exists=True):
    p = Path(os.path.abspath(path))
    info = p.parent.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o700):
        raise PermissionError('private authority directory required')
    if exists:
        info = p.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1):
            raise PermissionError('private authority database required')
    return p


class WitnessStore:
    def __init__(self, path, key, scopes):
        self.path = _private(path)
        if type(key) is not bytes or len(key) != 32:
            raise ValueError('authority key required')
        self.key = key
        if type(scopes) not in (set, frozenset) or not 1 <= len(scopes) <= MAX_SCOPES:
            raise ValueError('bounded scope set required')
        self.scopes = frozenset(_hex(s) for s in scopes)
        with self._transaction() as db:
            self._validate(db)

    @classmethod
    def provision(cls, path, key, entries):
        if type(key) is not bytes or len(key) != 32:
            raise ValueError('authority key required')
        if type(entries) is not dict or not 1 <= len(entries) <= MAX_SCOPES:
            raise ValueError('bounded initial scopes required')
        rows = [(_hex(s), 0, _hex(d)) for s,d in entries.items()]
        p = _private(path, exists=False)
        os.close(os.open(p, os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW, 0o600))
        db = sqlite3.connect(p)
        try:
            db.execute('PRAGMA synchronous=FULL')
            db.execute('BEGIN IMMEDIATE')
            db.execute(SCHEMA)
            db.execute('PRAGMA user_version=1')
            db.executemany('INSERT INTO witness VALUES(?,?,?,?)',
                [(*r, cls._tag(key,r)) for r in rows])
            db.commit()
        finally:
            db.close()
        fd = os.open(p.parent, os.O_DIRECTORY|os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return cls(p,key,set(entries))

    @staticmethod
    def _tag(key,row):
        return hmac.digest(key,encode(['qryptpath-witness-store-v1',*row]).encode(),'sha256').hex()

    @contextmanager
    def _transaction(self):
        _private(self.path)
        db=sqlite3.connect(self.path.as_uri()+'?mode=rw',uri=True,isolation_level=None,timeout=3)
        try:
            db.execute('PRAGMA trusted_schema=OFF')
            db.execute('PRAGMA synchronous=FULL')
            if db.execute('PRAGMA journal_mode').fetchone()!=('delete',):
                raise PermissionError('unexpected journal mode')
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def _validate(self,db):
        if db.execute('PRAGMA user_version').fetchone()!=(1,):
            raise PermissionError('unexpected authority version')
        schema=db.execute('SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name LIMIT 3').fetchall()
        expected=[('index','sqlite_autoindex_witness_1','witness',None),('table','witness','witness',SCHEMA)]
        if schema!=expected:
            raise PermissionError('unexpected authority schema')
        rows=db.execute('SELECT scope,counter,digest,tag FROM witness LIMIT ?', (MAX_SCOPES+1,)).fetchall()
        if len(rows)!=len(self.scopes) or {r[0] for r in rows}!=self.scopes:
            raise PermissionError('authority scope mismatch')
        result={}
        for scope,counter,digest,tag in rows:
            _receipt((counter,digest)); _hex(tag)
            if not hmac.compare_digest(tag,self._tag(self.key,(scope,counter,digest))):
                raise PermissionError('authority integrity mismatch')
            result[scope]=(counter,digest)
        return result

    def read(self,scope):
        _hex(scope)
        with self._transaction() as db:
            rows=self._validate(db)
            if scope not in rows:
                raise PermissionError('unknown scope')
            return rows[scope]

    def advance(self,scope,expected,digest):
        _hex(scope); _receipt(expected); _hex(digest)
        with self._transaction() as db:
            rows=self._validate(db)
            if (scope not in rows or rows[scope]!=expected or expected[0]==MAX_REV
                    or digest==expected[1]):
                raise PermissionError('exact CAS required')
            row=(scope,expected[0]+1,digest)
            if db.execute('UPDATE witness SET counter=?,digest=?,tag=? WHERE scope=? AND counter=? AND digest=?',
                          (row[1],digest,self._tag(self.key,row),scope,*expected)).rowcount!=1:
                raise PermissionError('CAS conflict')
        return row[1:]


def _peer(conn):
    return struct.unpack('iII',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))[1]


def _read_frame(conn):
    deadline=time.monotonic()+DEADLINE
    def exact(n):
        data=bytearray()
        while len(data)<n:
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise TimeoutError('frame deadline')
            conn.settimeout(remaining)
            part=conn.recv(n-len(data))
            if not part:
                raise EOFError('incomplete frame')
            data.extend(part)
        return bytes(data)
    n=struct.unpack('!I',exact(4))[0]
    if not 1<=n<=LIMIT:
        raise ValueError('invalid frame')
    raw=exact(n)
    value=json.loads(raw)
    if type(value) is not dict or encode(value).encode('ascii')!=raw:
        raise ValueError('noncanonical frame')
    return value


class WitnessServer:
    def __init__(self,store,path,owners):
        if type(store) is not WitnessStore or type(owners) is not dict or set(owners)!=store.scopes:
            raise ValueError('exact scope ownership map required')
        self.owners={s:_uid(u) for s,u in owners.items()}
        if os.geteuid()==0 or 0 in self.owners.values() or os.geteuid() in self.owners.values():
            raise PermissionError('distinct non-root service and client UIDs required')
        self.store=store
        self.path=_socket_path(path,os.geteuid())
        if self.path.parent==store.path.parent:
            raise ValueError('separate socket directory required')

    @contextmanager
    def listen(self):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as listener:
            listener.bind(str(self.path))
            try:
                os.chmod(self.path,0o666)
                listener.listen(8)
                yield listener
            finally:
                os.unlink(self.path)

    def serve_once(self,listener):
        conn,_=listener.accept()
        with conn:
            try:
                uid=_peer(conn)
                if uid not in self.owners.values():
                    return False
                req=_read_frame(conn)
                scope=_hex(req.get('scope'))
                if self.owners.get(scope)!=uid:
                    raise PermissionError('scope denied')
                if req.get('op')=='read' and set(req)=={'op','scope'}:
                    result=self.store.read(scope)
                elif req.get('op')=='advance' and set(req)=={'op','scope','expected','digest'}:
                    if type(req['expected']) is not list:
                        raise ValueError('invalid receipt')
                    result=self.store.advance(scope,_receipt(tuple(req['expected'])),_hex(req['digest']))
                else:
                    raise PermissionError('operation denied')
                conn.settimeout(DEADLINE)
                _send(conn,{'ok':True,'receipt':list(result)})
                return True
            except (OSError,ValueError,TypeError,EOFError,RecursionError,sqlite3.Error):
                try:
                    conn.settimeout(DEADLINE)
                    _send(conn,{'ok':False})
                except OSError:
                    pass
                return False


class WitnessClient(ReplayWitness):
    def __init__(self,path,service_uid):
        self.service_uid=_uid(service_uid)
        if self.service_uid in (0,os.geteuid()) or os.geteuid()==0:
            raise PermissionError('distinct non-root service and client UIDs required')
        self.path=_socket_path(path,self.service_uid)

    def enroll(self,scope,digest):
        raise PermissionError('offline provisioning only')

    def _call(self,req):
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            conn.settimeout(DEADLINE)
            conn.connect(str(self.path))
            if _peer(conn)!=self.service_uid:
                raise PermissionError('unexpected authority UID')
            _send(conn,req)
            reply=_read_frame(conn)
            if set(reply)!={'ok','receipt'} or reply['ok'] is not True or type(reply['receipt']) is not list:
                raise PermissionError('authority denied or outcome uncertain; no automatic retry')
            return _receipt(tuple(reply['receipt']))

    def read(self,scope):
        return self._call({'op':'read','scope':_hex(scope)})

    def advance(self,scope,expected,digest):
        expected=_receipt(expected); _hex(digest)
        if expected[0]==MAX_REV or digest==expected[1]:
            raise PermissionError('invalid successor')
        result=self._call({'op':'advance','scope':_hex(scope),'expected':list(expected),'digest':digest})
        if result!=(expected[0]+1,digest):
            raise PermissionError('unexpected successor; no automatic retry')
        return result
