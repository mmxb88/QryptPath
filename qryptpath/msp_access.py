"""Trusted in-process access broker; no remote endpoint or OS isolation."""
import hashlib
import hmac
import os
import secrets
import time
import threading
from pathlib import Path
from .core import identifier
from .msp_encrypted_workspace import EncryptedWorkspace,driver

ITERATIONS=600_000
SCHEMA=101
ROLES=('viewer','analyst')
MAX_ACCOUNTS=256
MAX_SESSIONS=128
SESSION_SECONDS=900


def password_bytes(password):
    if type(password) is not str: raise ValueError('password required')
    raw=password.encode('utf-8')
    if not 12<=len(raw)<=1024: raise ValueError('password length')
    return raw


def verifier(raw,salt):
    return hashlib.pbkdf2_hmac('sha256',raw,salt,ITERATIONS,dklen=32)


class AccessRegistry:
    """Separate encrypted database; backup/rollback policy is not yet integrated."""
    connection=EncryptedWorkspace.connection

    def __init__(self,path,key):
        self.path=Path(path).absolute()
        if type(key) is not bytes or len(key)!=32: raise ValueError('invalid key')
        self._key=key
        self._driver=driver()
        if self.path.is_symlink() or not self.path.is_file() or not self.path.stat().st_size:
            raise ValueError('existing registry required')
        with self.connection() as db:
            if db.execute('PRAGMA user_version').fetchone()!=(SCHEMA,):
                raise ValueError('registry schema mismatch')
            db.execute('SELECT username,role,tenant,active,epoch,salt,digest FROM accounts LIMIT 0')

    @classmethod
    def create(cls,path,key,admin,password):
        identifier(admin)
        raw=password_bytes(password)
        if type(key) is not bytes or len(key)!=32: raise ValueError('invalid key')
        obj=cls.__new__(cls)
        obj.path=Path(path).absolute()
        obj._key=key
        obj._driver=driver()
        salt=secrets.token_bytes(32)
        digest=verifier(raw,salt)
        fd=os.open(obj.path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
        os.close(fd)
        with obj.connection() as db:
            db.execute('''CREATE TABLE accounts(
                username TEXT PRIMARY KEY, role TEXT NOT NULL, tenant TEXT,
                active INTEGER NOT NULL, epoch INTEGER NOT NULL,
                salt BLOB NOT NULL, digest BLOB NOT NULL)''')
            db.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,?)',
                       (admin,'admin',None,1,1,salt,digest))
            db.execute('PRAGMA user_version=101')
        return cls(path,key)

    def account(self,username):
        identifier(username)
        with self.connection() as db:
            return db.execute('SELECT role,tenant,active,epoch,salt,digest FROM accounts WHERE username=?',(username,)).fetchone()

    def add(self,username,password,role,tenant):
        identifier(username)
        identifier(tenant)
        if role not in ROLES: raise ValueError('invalid role')
        raw=password_bytes(password)
        salt=secrets.token_bytes(32)
        digest=verifier(raw,salt)
        with self.connection() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT COUNT(*) FROM accounts').fetchone()[0]>=MAX_ACCOUNTS:
                raise ValueError('account limit')
            db.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,?)',
                       (username,role,tenant,1,1,salt,digest))

    def revoke(self,username):
        identifier(username)
        with self.connection() as db:
            changed=db.execute("UPDATE accounts SET active=0,epoch=epoch+1 WHERE username=? AND role<>'admin' AND active=1",(username,)).rowcount
            if changed!=1: raise ValueError('account not revocable')


class AccessBroker:
    """One trusted broker holds both keys. Never expose registry/workspace to clients."""
    def __init__(self,workspace,registry,clock=time.monotonic):
        if not isinstance(workspace,EncryptedWorkspace) or not isinstance(registry,AccessRegistry):
            raise ValueError('encrypted profiles required')
        if workspace.path==registry.path: raise ValueError('separate files required')
        self._workspace=workspace
        self._registry=registry
        self._clock=clock
        self._sessions={}
        self._lock=threading.RLock()

    def login(self,username,password):
        raw=password_bytes(password)
        identifier(username)
        with self._lock:
            account=self._registry.account(username)
            salt=account[4] if account else b'\0'*32
            digest=account[5] if account else b'\0'*32
            matched=hmac.compare_digest(verifier(raw,salt),digest)
            if not matched or not account or account[2]!=1:
                raise PermissionError('authentication refused')
            now=self._clock()
            self._sessions={k:v for k,v in self._sessions.items() if v[2]>now}
            if len(self._sessions)>=MAX_SESSIONS: raise PermissionError('session capacity')
            token=secrets.token_urlsafe(32)
            self._sessions[hashlib.sha256(token.encode()).digest()]=(username,account[3],now+SESSION_SECONDS)
            return token

    def _token_digest(self,token):
        if type(token) is not str or len(token)!=43 or not token.isascii():
            raise PermissionError('session refused')
        return hashlib.sha256(token.encode()).digest()

    def logout(self,token):
        with self._lock:
            self._sessions.pop(self._token_digest(token),None)

    def close(self):
        with self._lock:
            self._sessions.clear()

    def _authorize(self,token,action,tenant=None):
        digest=self._token_digest(token)
        session=self._sessions.get(digest)
        if not session or session[2]<=self._clock():
            self._sessions.pop(digest,None)
            raise PermissionError('session refused')
        account=self._registry.account(session[0])
        if not account or account[2]!=1 or account[3]!=session[1]:
            self._sessions.pop(digest,None)
            raise PermissionError('session revoked')
        role,scope=account[:2]
        if role=='admin' and scope is None: return role,scope
        if role not in ROLES or type(scope) is not str:
            raise PermissionError('permission refused')
        if action=='admin' or (action=='write' and role!='analyst'):
            raise PermissionError('permission refused')
        if tenant is not None and scope!=tenant:
            raise PermissionError('permission refused')
        return role,scope

    def add_user(self,token,username,password,role,tenant):
        with self._lock:
            self._authorize(token,'admin')
            self._registry.add(username,password,role,tenant)

    def revoke_user(self,token,username):
        with self._lock:
            self._authorize(token,'admin')
            self._registry.revoke(username)
            self._sessions={k:v for k,v in self._sessions.items() if v[0]!=username}

    def clients(self,token):
        with self._lock:
            role,scope=self._authorize(token,'read')
            if role=='admin':return self._workspace.clients()
            return [r for r in self._workspace.clients() if r['tenant']==scope]

    def history(self,token,tenant):
        with self._lock:
            self._authorize(token,'read',identifier(tenant))
            return self._workspace.history(tenant)

    def read(self,token,tenant,revision):
        with self._lock:
            self._authorize(token,'read',identifier(tenant))
            return self._workspace.read(tenant,revision)

    def compare(self,token,tenant,before,after):
        with self._lock:
            self._authorize(token,'read',identifier(tenant))
            return self._workspace.compare(tenant,before,after)

    def save(self,token,tenant,raw,fmt,horizon,expected_revision):
        with self._lock:
            self._authorize(token,'write',identifier(tenant))
            return self._workspace.save(tenant,raw,fmt,horizon,expected_revision)
