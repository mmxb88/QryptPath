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
SCHEMA=102
ROLES=('viewer','analyst')
MAX_ACCOUNTS=256
MAX_SESSIONS=128
SESSION_SECONDS=900
LOGIN_WINDOW=60
LOGIN_LIMIT=5
GLOBAL_LOGIN_LIMIT=40
MAX_TRACKED_NAMES=512


def password_bytes(password):
    if type(password) is not str: raise ValueError('password required')
    if len(password)>1024:raise ValueError('password length')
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
            binding=db.execute('SELECT workspace_id FROM binding WHERE singleton=1').fetchone()
            if not binding or type(binding[0]) is not bytes or len(binding[0])!=32: raise ValueError('invalid binding')

    @classmethod
    def create(cls,path,key,admin,password,*,workspace):
        if not isinstance(workspace,EncryptedWorkspace): raise ValueError('encrypted workspace required')
        if Path(path).absolute()==workspace.path: raise ValueError('separate files required')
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
        # Explicit one-time binding. Existing workspace data is not rewritten.
        workspace_id=bind_workspace(workspace)
        with obj.connection() as db:
            db.execute('''CREATE TABLE accounts(
                username TEXT PRIMARY KEY, role TEXT NOT NULL, tenant TEXT,
                active INTEGER NOT NULL, epoch INTEGER NOT NULL,
                salt BLOB NOT NULL, digest BLOB NOT NULL)''')
            db.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,?)',
                       (admin,'admin',None,1,1,salt,digest))
            db.execute('CREATE TABLE binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),workspace_id BLOB NOT NULL)')
            db.execute('INSERT INTO binding VALUES(1,?)',(workspace_id,))
            db.execute('PRAGMA user_version=102')
        return cls(path,key)

    def workspace_id(self):
        with self.connection() as db:
            row=db.execute('SELECT workspace_id FROM binding WHERE singleton=1').fetchone()
            if not row or type(row[0]) is not bytes or len(row[0])!=32: raise ValueError('invalid binding')
            return row[0]

    def account(self,username):
        identifier(username)
        with self.connection() as db:
            return db.execute('SELECT role,tenant,active,epoch,salt,digest FROM accounts WHERE username=?',(username,)).fetchone()

    def users(self):
        # Only public account metadata, never password material or session state.
        with self.connection() as db:
            rows=db.execute('SELECT username,role,tenant,active FROM accounts ORDER BY username LIMIT ?',(MAX_ACCOUNTS+1,)).fetchall()
        if len(rows)>MAX_ACCOUNTS:raise ValueError('account capacity')
        result=[]
        for username,role,tenant,active in rows:
            identifier(username)
            if active not in (0,1) or (role=='admin' and (tenant is not None or active!=1)) or (role!='admin' and role not in ROLES):raise ValueError('invalid account metadata')
            if role!='admin':identifier(tenant)
            result.append(dict(username=username,role=role,tenant=tenant,active=bool(active)))
        return result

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


def bind_workspace(workspace):
    with workspace.connection() as db:
        db.execute('BEGIN IMMEDIATE')
        db.execute('CREATE TABLE IF NOT EXISTS access_binding(singleton INTEGER PRIMARY KEY CHECK(singleton=1),workspace_id BLOB NOT NULL)')
        row=db.execute('SELECT workspace_id FROM access_binding WHERE singleton=1').fetchone()
        if row is not None:
            raise ValueError('workspace already bound')
        value=secrets.token_bytes(32)
        db.execute('INSERT INTO access_binding VALUES(1,?)',(value,))
        return value


def read_binding(workspace):
    with workspace.connection() as db:
        row=db.execute('SELECT workspace_id FROM access_binding WHERE singleton=1').fetchone()
        if not row or type(row[0]) is not bytes or len(row[0])!=32: raise ValueError('invalid workspace binding')
        return row[0]


class AccessBroker:
    """One trusted broker holds both keys. Never expose registry/workspace to clients."""
    def __init__(self,workspace,registry,clock=time.monotonic):
        if not isinstance(workspace,EncryptedWorkspace) or not isinstance(registry,AccessRegistry):
            raise ValueError('encrypted profiles required')
        if workspace.path==registry.path: raise ValueError('separate files required')
        if not hmac.compare_digest(read_binding(workspace),registry.workspace_id()):
            raise ValueError('workspace registry mismatch')
        self._workspace=workspace
        self._registry=registry
        self._clock=clock
        self._sessions={}
        self._attempts={}
        self._global_attempts=[]
        self._lock=threading.RLock()
        self._closed=False

    def _admit_login(self,username):
        now=self._clock()
        self._global_attempts=[t for t in self._global_attempts if now-t<LOGIN_WINDOW]
        self._attempts={k:[t for t in times if now-t<LOGIN_WINDOW] for k,times in self._attempts.items()}
        self._attempts={k:times for k,times in self._attempts.items() if times}
        if len(self._global_attempts)>=GLOBAL_LOGIN_LIMIT: raise PermissionError('authentication temporarily limited')
        if len(self._attempts)>=MAX_TRACKED_NAMES and username not in self._attempts: raise PermissionError('authentication temporarily limited')
        attempts=self._attempts.setdefault(username,[])
        if len(attempts)>=LOGIN_LIMIT: raise PermissionError('authentication temporarily limited')
        attempts.append(now)
        self._global_attempts.append(now)

    def login(self,username,password):
        raw=password_bytes(password)
        identifier(username)
        with self._lock:
            if self._closed:raise PermissionError('broker closed')
            if not hmac.compare_digest(read_binding(self._workspace),self._registry.workspace_id()):
                self._sessions.clear()
                raise PermissionError('workspace registry mismatch')
            self._admit_login(username)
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
        """Terminal shutdown; construct a new broker to reopen."""
        with self._lock:
            self._closed=True
            self._sessions.clear()
            self._attempts.clear()
            self._global_attempts.clear()

    def _authorize(self,token,action,tenant=None):
        if self._closed:raise PermissionError('broker closed')
        if type(action) is not str or action not in ('read','write','admin'):
            raise PermissionError('permission refused')
        if action=='write' and tenant is None:
            raise PermissionError('permission refused')
        if not hmac.compare_digest(read_binding(self._workspace),self._registry.workspace_id()):
            self._sessions.clear()
            raise PermissionError('workspace registry mismatch')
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

    def list_users(self,token):
        with self._lock:
            self._authorize(token,'admin')
            return self._registry.users()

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
            # Creating a tenant is an administrative operation even for a preassigned analyst.
            self._authorize(token,'admin' if expected_revision==0 else 'write',identifier(tenant))
            return self._workspace.save(tenant,raw,fmt,horizon,expected_revision)
