import json
import secrets
import tempfile
import unittest
from pathlib import Path
from qryptpath.msp_access import AccessRegistry,AccessBroker,SESSION_SECONDS,LOGIN_WINDOW,LOGIN_LIMIT,GLOBAL_LOGIN_LIMIT
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_workspace import Workspace

ROOT=Path(__file__).resolve().parents[1]
RAW=(ROOT/'examples/synthetic.json').read_bytes()
PW='synthetic-only-password'
ADMIN='synthetic-admin-password'


def raw_for(tenant):
    d=json.loads(RAW)
    d['tenant']=tenant
    return json.dumps(d).encode()


class AccessTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.w=EncryptedWorkspace.create(self.base/'workspace.db',secrets.token_bytes(32))
        self.w.save('alpha',raw_for('alpha'),'json',[60,180],0)
        self.w.save('beta',raw_for('beta'),'json',[60,180],0)
        self.key=secrets.token_bytes(32)
        self.r=AccessRegistry.create(self.base/'access.db',self.key,'admin',ADMIN,workspace=self.w)
        self.now=100
        self.b=AccessBroker(self.w,self.r,clock=lambda:self.now)
        self.admin=self.b.login('admin',ADMIN)

    def user(self,role='viewer',name='testuser',tenant='alpha'):
        self.b.add_user(self.admin,name,PW,role,tenant)
        return self.b.login(name,PW)

    def test_identity_persistence(self):
        self.user()
        r=AccessRegistry(self.r.path,self.key)
        b=AccessBroker(self.w,r)
        self.assertEqual(b.clients(b.login('testuser',PW)),[{'tenant':'alpha','revision':1}])
        raw=self.r.path.read_bytes()
        self.assertNotIn(PW.encode(),raw)
        self.assertNotIn(b'testuser',raw)
        with self.assertRaises(ValueError): AccessRegistry(self.r.path,secrets.token_bytes(32))

    def test_authentication_refused(self):
        self.user()
        for u,p in [('testuser','wrong-password-123'),('missing',PW)]:
            with self.assertRaises(PermissionError):self.b.login(u,p)
        with self.assertRaises(ValueError):self.b.login('testuser','short')

    def test_viewer_scope(self):
        t=self.user()
        self.assertEqual(self.b.clients(t),[{'tenant':'alpha','revision':1}])
        self.assertEqual(self.b.read(t,'alpha',1)['report']['inventory_size'],5)
        for call in [lambda:self.b.history(t,'beta'),lambda:self.b.read(t,'beta',1),lambda:self.b.compare(t,'beta',1,2),lambda:self.b.save(t,'alpha',raw_for('alpha'),'json',[60,180],1)]:
            with self.assertRaises(PermissionError):call()

    def test_analyst_scope(self):
        t=self.user('analyst')
        self.assertEqual(self.b.save(t,'alpha',raw_for('alpha'),'json',[60,180],1),2)
        self.assertEqual(self.b.compare(t,'alpha',1,2)['retained'],5)
        with self.assertRaises(PermissionError): self.b.save(t,'beta',raw_for('beta'),'json',[60,180],1)
        self.assertEqual(len(self.w.history('beta')),1)

    def test_tenant_mismatch(self):
        t=self.user('analyst')
        with self.assertRaises(ValueError):self.b.save(t,'alpha',raw_for('beta'),'json',[60,180],1)
        self.assertEqual(len(self.w.history('alpha')),1)

    def test_admin_only(self):
        t=self.user('analyst')
        self.assertEqual(len(self.b.clients(self.admin)),2)
        with self.assertRaises(PermissionError):self.b.add_user(t,'other',PW,'viewer','beta')
        with self.assertRaises(PermissionError):self.b.revoke_user(t,'testuser')
        with self.assertRaises(ValueError):self.b.revoke_user(self.admin,'admin')

    def test_revocation(self):
        t=self.user()
        t2=self.b.login('testuser',PW)
        self.b.revoke_user(self.admin,'testuser')
        for token in (t,t2):
            with self.assertRaises(PermissionError):self.b.clients(token)
        with self.assertRaises(PermissionError):self.b.login('testuser',PW)

    def test_expiry_and_logout(self):
        t=self.user()
        self.b.logout(t)
        with self.assertRaises(PermissionError):self.b.clients(t)
        t=self.b.login('testuser',PW)
        self.now+=SESSION_SECONDS
        with self.assertRaises(PermissionError):self.b.clients(t)

    def test_restart_and_close(self):
        t=self.user()
        other=AccessBroker(self.w,self.r)
        with self.assertRaises(PermissionError):other.clients(t)
        self.b.close()
        with self.assertRaises(PermissionError):self.b.clients(t)

    def test_no_plaintext_or_overwrite(self):
        with self.assertRaises(ValueError):AccessBroker(Workspace.create(self.base/'plain.db'),self.r)
        before=self.r.path.read_bytes()
        with self.assertRaises(FileExistsError):AccessRegistry.create(self.r.path,self.key,'another',ADMIN,workspace=self.w)
        self.assertEqual(self.r.path.read_bytes(),before)

    def test_wrong_workspace_refused(self):
        other=EncryptedWorkspace.create(self.base/'other.db',secrets.token_bytes(32))
        other_registry=AccessRegistry.create(self.base/'other-access.db',secrets.token_bytes(32),'admin',ADMIN,workspace=other)
        with self.assertRaises(ValueError): AccessBroker(self.w,other_registry)
        with self.assertRaises(ValueError): AccessBroker(other,self.r)

    def test_unbound_and_rebind_refused(self):
        other=EncryptedWorkspace.create(self.base/'unbound.db',secrets.token_bytes(32))
        with self.assertRaises(ValueError): AccessBroker(other,self.r)
        with self.assertRaises(ValueError): AccessRegistry.create(self.base/'duplicate.db',self.key,'admin',ADMIN,workspace=self.w)
        self.assertEqual(len(self.b.clients(self.admin)),2)

    def test_throttle_and_recovery(self):
        self.b.add_user(self.admin,'limited',PW,'viewer','alpha')
        for _ in range(LOGIN_LIMIT):
            with self.assertRaisesRegex(PermissionError,'authentication refused'): self.b.login('limited','wrong-password-123')
        with self.assertRaisesRegex(PermissionError,'temporarily limited'): self.b.login('limited',PW)
        self.now+=LOGIN_WINDOW
        self.assertEqual(self.b.clients(self.b.login('limited',PW)),[{'tenant':'alpha','revision':1}])

    def test_global_limit(self):
        for i in range(GLOBAL_LOGIN_LIMIT-1):
            with self.assertRaisesRegex(PermissionError,'authentication refused'): self.b.login('missing-'+str(i),PW)
        with self.assertRaisesRegex(PermissionError,'temporarily limited'): self.b.login('admin',ADMIN)
        self.now+=LOGIN_WINDOW
        self.assertEqual(len(self.b.clients(self.b.login('admin',ADMIN))),2)

    def test_binding_change_revokes_sessions(self):
        with self.w.connection() as db:
            db.execute('UPDATE access_binding SET workspace_id=?',(secrets.token_bytes(32),))
        with self.assertRaises(PermissionError):self.b.clients(self.admin)
        self.assertFalse(self.b._sessions)

    def test_closed_broker_is_terminal(self):
        token=self.user()
        self.b.close()
        self.b.close()
        self.assertFalse(self.b._sessions)
        self.assertFalse(self.b._attempts)
        self.assertFalse(self.b._global_attempts)
        for username,password in [('admin',ADMIN),('testuser',PW)]:
            with self.assertRaisesRegex(PermissionError,'broker closed'):
                self.b.login(username,password)
        for value in (token,self.admin):
            with self.assertRaisesRegex(PermissionError,'broker closed'):
                self.b.clients(value)
        new=AccessBroker(self.w,self.r)
        try:
            self.assertEqual(len(new.clients(new.login('admin',ADMIN))),2)
        finally:new.close()

    def test_unknown_actions_fail_closed_for_every_role(self):
        viewer=self.user('viewer','viewer-a')
        analyst=self.user('analyst','analyst-a')
        for token in (viewer,analyst,self.admin):
            for action in ('delete','export','READ','',None,[],True):
                with self.subTest(action=action):
                    with self.assertRaises(PermissionError):
                        self.b._authorize(token,action,'alpha')
            with self.assertRaises(PermissionError):
                self.b._authorize(token,'write')
        self.assertEqual(self.b._authorize(viewer,'read','alpha'),('viewer','alpha'))
        self.assertEqual(self.b._authorize(analyst,'write','alpha'),('analyst','alpha'))
        self.assertEqual(self.b._authorize(self.admin,'admin'),('admin',None))

if __name__=='__main__':unittest.main()
