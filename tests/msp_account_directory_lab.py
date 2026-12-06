"""Administrator-only account directory with real encrypted registry and mandatory audit."""
import secrets,unittest,tempfile
from pathlib import Path
from qryptpath.msp_access import AccessRegistry,AccessBroker
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_windows_rpc import AuditedDispatcher,encode_frame,decode_frame

PW='fictional-account-password'
class AccountDirectoryTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        p=Path(t.name);self.key=secrets.token_bytes(32)
        self.w=EncryptedWorkspace.create(p/'workspace.db',secrets.token_bytes(32))
        self.r=AccessRegistry.create(p/'registry.db',self.key,'admin',PW,workspace=self.w)
        self.b=AccessBroker(self.w,self.r);self.addCleanup(self.b.close)
        self.j=AuditJournal.create(p/'audit.db',secrets.token_bytes(32))
        self.d=AuditedDispatcher(self.b,self.j)
        self.admin=self.login('admin')
    def call(self,op,**args):
        return decode_frame(self.d.exchange(encode_frame(dict(operation=op,args=args))))
    def login(self,user):
        r=self.call('login',username=user,password=PW)
        self.assertTrue(r['ok']);return r['result']
    def add(self,user,role,tenant):
        self.assertTrue(self.call('add_user',token=self.admin,username=user,password=PW,role=role,tenant=tenant)['ok'])
    def test_exact_metadata(self):
        self.add('reader','viewer','alpha');self.add('writer','analyst','beta')
        rows=self.call('list_users',token=self.admin)['result']
        self.assertEqual(rows,[dict(username='admin',role='admin',tenant=None,active=True),dict(username='reader',role='viewer',tenant='alpha',active=True),dict(username='writer',role='analyst',tenant='beta',active=True)])
        self.assertNotIn(PW,str(rows));self.assertNotIn(self.admin,str(rows))
    def test_scoped_denial(self):
        for name,role in (('reader','viewer'),('writer','analyst')):
            self.add(name,role,'alpha');token=self.login(name)
            self.assertEqual(self.call('list_users',token=token)['error'],'permission-refused')
    def test_revoked_persists(self):
        self.add('reader','viewer','alpha');token=self.login('reader')
        self.assertTrue(self.call('revoke_user',token=self.admin,username='reader')['ok'])
        self.assertEqual(self.call('clients',token=token)['error'],'permission-refused')
        reopened=AccessRegistry(self.r.path,self.key)
        self.assertEqual(reopened.users()[-1],dict(username='reader',role='viewer',tenant='alpha',active=False))
    def test_admin_not_revocable(self):
        self.assertEqual(self.call('revoke_user',token=self.admin,username='admin')['error'],'invalid-request')
        self.assertTrue(self.call('list_users',token=self.admin)['result'][0]['active'])
    def test_audit(self):
        self.add('reader','viewer','alpha');token=self.login('reader')
        self.call('list_users',token=self.admin);self.call('list_users',token=token)
        events=self.j.events()
        rows=[e for e in events if e['operation']=='list_users']
        self.assertEqual([e['state'] for e in rows],['intent','success','intent','permission-refused'])
        self.assertNotIn(PW,str(events));self.assertNotIn(token,str(events));self.assertNotIn('reader',str(events))
        self.assertTrue(self.j.verify()['valid']);self.assertEqual(self.j.verify()['unresolved_intents'],0)
    def test_logout_and_invalid_shape(self):
        self.assertEqual(self.call('list_users',token=self.admin,tenant='alpha')['error'],'invalid-request')
        self.call('logout',token=self.admin)
        self.assertEqual(self.call('list_users',token=self.admin)['error'],'permission-refused')
if __name__=='__main__':unittest.main()
