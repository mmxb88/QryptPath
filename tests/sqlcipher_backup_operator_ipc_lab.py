"""R5.51 separate operator UID and service-owned encrypted backup laboratory."""
import json
import os
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import sqlcipher_anchored_portfolio_lab as mutation_lab
from qryptpath.msp_backup_keys import initialize, reference, key_id
from qryptpath.msp_cipher_restore import RestoreExternal, RestoreRegistry
from qryptpath.msp_backup_operator_ipc import BackupOperatorServer

OPERATOR, PORTFOLIO = 65533, 65534
CHILD = """
import json, os, socket, sys
from qryptpath.msp_backup_operator_ipc import BackupOperatorClient
from qryptpath.msp_restore_anchor_ipc import _send, _recv
p = json.loads(sys.argv[1])
assert os.geteuid() == p['uid']
if p['mode'] == 'files':
    for name in p['paths']:
        for flags in (os.O_RDONLY, os.O_WRONLY):
            try:
                fd = os.open(name, flags)
            except PermissionError:
                continue
            os.close(fd)
            raise AssertionError('private file accessible')
elif p['mode'] == 'raw':
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(p['socket'])
        _send(s, p['request'])
        assert _recv(s) == {'ok': False}
else:
    c = BackupOperatorClient(p['socket'], 0)
    try:
        result = c.call(p['op'])
    except (OSError, EOFError):
        if p['mode'] != 'denied':
            raise
    else:
        assert p['mode'] != 'denied'
        print(json.dumps(result))
"""


class BackupOperatorLab(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0)
        f = mutation_lab.MutationLab('test_write_read_and_reopen')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.base.chmod(0o755)
        self.socketdir = self.base/'socket'
        self.socketdir.mkdir(mode=0o711)
        self.sock = self.socketdir/'backup.sock'
        self.private = self.base/'private'
        self.private.mkdir(mode=0o700)
        self.policy_dir, self.external_dir, self.data, self.receipts, self.out = [
            self.private/n for n in ('policy','external','data','receipts','restore')]
        for directory in (self.policy_dir, self.external_dir, self.data, self.receipts, self.out):
            directory.mkdir(mode=0o700)
        self.b, self.receipt, self.r, self.service_key = [
            secrets.token_bytes(32) for _ in range(4)]
        self.external = RestoreExternal.initialize(self.external_dir/'root.db',
            f.identity, f.client, self.service_key, reference(initialize(self.b)))
        self.registry = RestoreRegistry.initialize(self.policy_dir/'policy.db',
            self.external, self.b, self.r)
        self.keyfile = self.private/'keys'
        self.keyfile.write_bytes(self.b+self.receipt+self.r+self.service_key)
        self.keyfile.chmod(0o600)
        self.server = self.make_server()

    def make_server(self, **overrides):
        args = dict(data_dir=self.data, receipt_dir=self.receipts, destination_dir=self.out,
            name='snapshot.qpbk', destination_name='restored.db',
            backup_key=self.b, receipt_key=self.receipt)
        args.update(overrides)
        return BackupOperatorServer(self.f.p,self.registry,self.sock,
            OPERATOR,PORTFOLIO,**args)

    def child(self, mode, uid=OPERATOR, **extra):
        payload = dict(mode=mode, uid=uid, socket=str(self.sock), **extra)
        r = subprocess.run([sys.executable,'-c',CHILD,json.dumps(payload)],
            user=uid,group=uid,extra_groups=[],capture_output=True,text=True,timeout=20)
        self.assertEqual(r.returncode,0,r.stdout+r.stderr)
        return json.loads(r.stdout) if r.stdout.strip() else None

    def exchange(self, mode, accepted, **extra):
        outcomes, errors = [], []
        def worker(listener):
            try:
                outcomes.append(self.server.serve_once(listener))
            except BaseException as exc:
                errors.append(exc)
        with self.server.listen() as listener:
            listener.settimeout(10)
            thread = threading.Thread(target=worker,args=(listener,),daemon=True)
            thread.start()
            try:
                result = self.child(mode,**extra)
            finally:
                thread.join(12)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors,errors)
        self.assertEqual(outcomes,[accepted])
        return result

    def call(self, op):
        return self.exchange('ok',True,op=op)

    def publish(self):
        self.call('stage')
        self.call('finish')

    def test_full_encrypted_roundtrip_and_private_files(self):
        original = self.f.f.path.read_bytes()
        self.publish()
        self.assertEqual(self.call('restore'),dict(operation='restore',
            restore_executed=True,runtime_authorized=False))
        target = self.out/'restored.db'
        self.assertEqual(target.read_bytes(),original)
        self.assertEqual(self.f.f.path.read_bytes(),original)
        self.assertEqual(self.external.read()[0],3)
        self.f.assert_current(0)
        paths = [str(p) for p in (target,self.data/'snapshot.qpbk',self.keyfile,
                 self.registry.path,self.external.path,self.f.f.path,self.f.root)]
        self.child('files',paths=paths)
        self.child('files',uid=PORTFOLIO,paths=paths)

    def test_portfolio_uid_denied_before_reservation(self):
        before = self.external.read()
        self.exchange('denied',False,uid=PORTFOLIO,op='stage')
        self.assertEqual(self.external.read(),before)
        self.assertFalse(any(self.data.iterdir()))

    def test_extra_fields_and_unknown_operation_denied(self):
        before = self.external.read()
        for req in (dict(op='stage',path='/tmp/other'),
                    dict(op='restore',checkpoint={}),dict(op='activate')):
            self.exchange('raw',False,request=req)
        self.assertEqual(self.external.read(),before)
        self.assertFalse(any(self.data.iterdir()))

    def test_stale_backup_denied_after_portfolio_mutation(self):
        from test_msp_portfolio import document
        self.publish()
        self.f.p.put(self.f.f.token,'a',document('a'),1)
        self.f.assert_current(1)
        self.exchange('denied',False,op='restore')
        self.assertFalse(any(self.out.iterdir()))
        self.assertTrue(self.external.read()[2])

    def test_pending_anchor_denies_backup_before_policy_reservation(self):
        from test_msp_portfolio import document
        with patch.object(self.f.anchor,'_finish_mutation',side_effect=OSError('lost')):
            with self.assertRaises(OSError):
                self.f.p.put(self.f.f.token,'a',document('a'),1)
        before = self.external.read()
        self.exchange('denied',False,op='stage')
        self.assertEqual(self.external.read(),before)
        self.assertTrue(self.f.anchor.read()[2])

    def test_revoked_key_denies_restore(self):
        self.publish()
        self.registry.change(self.external.read(),revoke=key_id(self.b))
        before = self.external.read()
        self.exchange('denied',False,op='restore')
        self.assertEqual(self.external.read(),before)
        self.assertFalse(any(self.out.iterdir()))

    def test_no_overwrite(self):
        self.publish()
        target = self.out/'restored.db'
        target.write_bytes(b'existing')
        before = self.external.read()
        self.exchange('denied',False,op='restore')
        self.assertEqual(target.read_bytes(),b'existing')
        self.assertEqual(self.external.read(),before)

    def test_invalid_configuration_denied(self):
        with self.assertRaises(ValueError):
            self.make_server(backup_key=self.receipt)
        with self.assertRaises(ValueError):
            self.make_server(destination_dir=self.data)
        with self.assertRaises(ValueError):
            self.make_server(destination_name='../outside.db')

    def test_lost_policy_ack_blocks_followup(self):
        with patch.object(self.external,'end_backup',side_effect=OSError('lost')):
            self.exchange('denied',False,op='stage')
        before = self.external.read()
        self.assertTrue(before[2])
        self.exchange('denied',False,op='finish')
        self.assertEqual(self.external.read(),before)
        self.assertFalse((self.data/'snapshot.qpbk').exists())
