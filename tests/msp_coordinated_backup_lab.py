"""Synthetic offline coordinated SQLCipher backup and recovery tests."""
import copy,hashlib,json,os,secrets,tempfile,unittest
from pathlib import Path
from qryptpath.msp_access import AccessBroker,AccessRegistry
from qryptpath.msp_encrypted_workspace import EncryptedWorkspace
from qryptpath.msp_service_audit import AuditJournal
from qryptpath.msp_windows_rpc import AuditedDispatcher,encode_frame,decode_frame
from qryptpath.msp_coordinated_backup import NAMES,backup,restore,canonical,sign

RAW=(Path(__file__).resolve().parents[1]/'examples/synthetic.json').read_bytes()
PW='fictional-test-password'

def raw_for(tenant):
    v=json.loads(RAW);v['tenant']=tenant
    return json.dumps(v).encode()

class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name);self.src=self.root/'source';self.src.mkdir(mode=0o700)
        self.copy=self.root/'backup';self.dst=self.root/'restored'
        self.keys={n:secrets.token_bytes(32) for n in NAMES}
        self.recovery=secrets.token_bytes(32)
        self.w=EncryptedWorkspace.create(self.src/NAMES[0],self.keys[NAMES[0]])
        for tenant in ('alpha','beta'):self.w.save(tenant,raw_for(tenant),'json',[60,180],0)
        self.r=AccessRegistry.create(self.src/NAMES[1],self.keys[NAMES[1]],'admin',PW,workspace=self.w)
        self.r.add('analyst',PW,'analyst','alpha')
        self.r.add('revoked',PW,'viewer','beta');self.r.revoke('revoked')
        self.j=AuditJournal.create(self.src/NAMES[2],self.keys[NAMES[2]])
        b=AccessBroker(self.w,self.r)
        d=AuditedDispatcher(b,self.j)
        login=decode_frame(d.exchange(encode_frame({'operation':'login','args':{'username':'analyst','password':PW}})))
        self.token=login['result'];self.assertTrue(login['ok'])
        b.close()
    def hashes(self,p):
        return {n:hashlib.sha256((p/n).read_bytes()).hexdigest() for n in NAMES}
    def save(self):
        return backup(self.src,self.copy,self.keys,self.recovery,offline=True)
    def recover(self,keys=None,recovery=None):
        return restore(self.copy,self.dst,keys or self.keys,recovery or self.recovery,offline=True)
    def test_roundtrip(self):
        before=self.hashes(self.src)
        manifest=self.save();result=self.recover()
        self.assertEqual(before,self.hashes(self.src));self.assertEqual(before,self.hashes(self.dst))
        self.assertEqual(set(x.name for x in self.copy.iterdir()),set(NAMES)|{'MANIFEST.json'})
        self.assertEqual(set(x.name for x in self.dst.iterdir()),set(NAMES))
        self.assertEqual(result['snapshots'],2);self.assertEqual(result['audit_events'],2)
        self.assertFalse(result['keys_copied']);self.assertFalse(result['external_freshness_verified'])
        self.assertEqual(manifest['backup_id'],result['backup_id'])
        w=EncryptedWorkspace(self.dst/NAMES[0],self.keys[NAMES[0]])
        r=AccessRegistry(self.dst/NAMES[1],self.keys[NAMES[1]])
        j=AuditJournal(self.dst/NAMES[2],self.keys[NAMES[2]])
        b=AccessBroker(w,r);self.addCleanup(b.close)
        with self.assertRaises(PermissionError):b.clients(self.token)
        token=b.login('analyst',PW)
        self.assertEqual(b.clients(token),[{'tenant':'alpha','revision':1}])
        with self.assertRaises(PermissionError):b.read(token,'beta',1)
        with self.assertRaises(PermissionError):b.login('revoked',PW)
        self.assertEqual(j.events(),self.j.events())
    def test_requires_confirmation(self):
        with self.assertRaises(ValueError):backup(self.src,self.copy,self.keys,self.recovery)
        self.assertFalse(self.copy.exists())
        self.save()
        with self.assertRaises(ValueError):restore(self.copy,self.dst,self.keys,self.recovery)
        self.assertFalse(self.dst.exists())
    def test_wrong_recovery_key(self):
        self.save()
        with self.assertRaises(ValueError):self.recover(recovery=secrets.token_bytes(32))
        self.assertFalse(self.dst.exists())
    def test_wrong_database_key(self):
        self.save()
        for n in NAMES:
            k=dict(self.keys);k[n]=secrets.token_bytes(32)
            with self.assertRaises(ValueError):self.recover(keys=k)
            self.assertFalse(self.dst.exists())
    def test_payload_tamper(self):
        self.save()
        p=self.copy/NAMES[0];data=bytearray(p.read_bytes());data[-1]^=1;p.write_bytes(data)
        with self.assertRaises(ValueError):self.recover()
        self.assertFalse(self.dst.exists())
    def test_manifest_tamper(self):
        self.save()
        p=self.copy/'MANIFEST.json';v=json.loads(p.read_text());v['manifest']['proof']['snapshots']=99
        p.write_text(json.dumps(v,sort_keys=True,separators=(',',':')))
        with self.assertRaises(ValueError):self.recover()
        self.assertFalse(self.dst.exists())
    def test_unresolved_audit(self):
        self.j.append(secrets.token_hex(16),'save','intent')
        with self.assertRaises(ValueError):self.save()
        self.assertFalse(self.copy.exists())
    def test_sidecar_refusal(self):
        (self.src/'audit.db-journal').write_bytes(b'fictional')
        with self.assertRaises(ValueError):self.save()
        self.assertFalse(self.copy.exists())
    def test_no_overwrite(self):
        self.save();before=self.hashes(self.copy)
        with self.assertRaises(FileExistsError):self.save()
        self.assertEqual(before,self.hashes(self.copy))
        self.dst.mkdir(mode=0o700);(self.dst/'marker').write_bytes(b'keep')
        with self.assertRaises(FileExistsError):self.recover()
        self.assertEqual((self.dst/'marker').read_bytes(),b'keep')
    def test_mismatched_registry(self):
        other=self.root/'other';other.mkdir(mode=0o700)
        w=EncryptedWorkspace.create(other/NAMES[0],secrets.token_bytes(32))
        AccessRegistry.create(other/NAMES[1],self.keys[NAMES[1]],'admin',PW,workspace=w)
        (self.src/NAMES[1]).write_bytes((other/NAMES[1]).read_bytes())
        with self.assertRaises(ValueError):self.save()
        self.assertFalse(self.copy.exists())
    def test_extra_backup_member(self):
        self.save();(self.copy/'unexpected.txt').write_text('fictional')
        with self.assertRaises(ValueError):self.recover()
        self.assertFalse(self.dst.exists())
    def test_distinct_keys(self):
        with self.assertRaises(ValueError):backup(self.src,self.copy,self.keys,self.keys[NAMES[0]],offline=True)
        self.assertFalse(self.copy.exists())


    def test_nested_backup_destination_refused_before_mutation(self):
        before=self.hashes(self.src)
        members=set(self.src.iterdir())
        with self.assertRaisesRegex(ValueError,'separate non-nested'):
            backup(self.src,self.src/'nested',self.keys,self.recovery,offline=True)
        self.assertEqual(set(self.src.iterdir()),members)
        self.assertEqual(self.hashes(self.src),before)

    def test_nested_restore_destination_refused_before_mutation(self):
        self.save()
        before=self.hashes(self.copy)
        members=set(self.copy.iterdir())
        manifest=(self.copy/'MANIFEST.json').read_bytes()
        with self.assertRaisesRegex(ValueError,'separate non-nested'):
            restore(self.copy,self.copy/'nested',self.keys,self.recovery,offline=True)
        self.assertEqual(set(self.copy.iterdir()),members)
        self.assertEqual(self.hashes(self.copy),before)
        self.assertEqual((self.copy/'MANIFEST.json').read_bytes(),manifest)

    def test_authenticated_manifest_schema_rejects_wrong_types(self):
        self.save()
        p=self.copy/'MANIFEST.json'
        original=p.read_bytes()
        base=json.loads(original)['manifest']
        for label,mutate in (
            ('boolean-schema',lambda m:m.update(schema=True)),
            ('float-schema',lambda m:m.update(schema=1.0)),
            ('float-size',lambda m:m['files'][NAMES[0]].update(size=float(m['files'][NAMES[0]]['size']))),
            ('float-count',lambda m:m['proof'].update(snapshots=2.0)),
            ('wrong-workspace-id',lambda m:m['proof'].update(workspace_id='z'*64)),
            ('wrong-backup-id-type',lambda m:m.update(backup_id=123)),
            ('wrong-file-map-type',lambda m:m.update(files=[])),
            ('unexpected-proof-field',lambda m:m['proof'].update(extra=True)),
        ):
            with self.subTest(case=label):
                m=copy.deepcopy(base);mutate(m)
                p.write_bytes(canonical(dict(manifest=m,mac=sign(m,self.recovery))))
                with self.assertRaises(ValueError):
                    self.recover()
                self.assertFalse(self.dst.exists())
        p.write_bytes(original)
        self.assertTrue(self.recover()['restored'])

    def test_nonascii_mac_rejected_consistently(self):
        self.save()
        p=self.copy/'MANIFEST.json'
        value=json.loads(p.read_bytes())
        value['mac']='é'*64
        p.write_bytes(canonical(value))
        with self.assertRaisesRegex(ValueError,'manifest authentication refused'):
            self.recover()
        self.assertFalse(self.dst.exists())

if __name__=='__main__':unittest.main()
