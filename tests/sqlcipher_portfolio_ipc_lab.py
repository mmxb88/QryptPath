"""R5.50 separate-UID service-owned portfolio laboratory."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from qryptpath.msp_portfolio_ipc import PortfolioServer, PortfolioClient
import sqlcipher_anchored_portfolio_lab as mutation_lab
from test_msp_portfolio import document

CLIENT, OTHER = 65534, 65533
CHILD = """
import json, os, socket, sys
from pathlib import Path
from qryptpath.msp_portfolio_ipc import PortfolioClient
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
    c = PortfolioClient(p['socket'], 0)
    try:
        result = c.call(p['op'], **p['fields'])
    except (OSError, EOFError):
        if p['mode'] != 'denied':
            raise
    else:
        assert p['mode'] != 'denied'
        print(json.dumps(result))
"""


class PortfolioIPCLab(unittest.TestCase):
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
        self.sock = self.socketdir/'portfolio.sock'
        self.keys = f.f.path.parent/'keys'
        self.keys.write_bytes(f.f.a + f.f.s + f.key)
        self.keys.chmod(0o600)
        self.server = PortfolioServer(f.p, self.sock, CLIENT)

    def child(self, mode, uid=CLIENT, **extra):
        payload = dict(mode=mode, uid=uid, socket=str(self.sock), **extra)
        r = subprocess.run([sys.executable, '-c', CHILD, json.dumps(payload)],
            user=uid, group=uid, extra_groups=[], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stdout+r.stderr)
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
            thread = threading.Thread(target=worker, args=(listener,), daemon=True)
            thread.start()
            try:
                result = self.child(mode, **extra)
            finally:
                thread.join(12)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors, errors)
        self.assertEqual(outcomes, [accepted])
        return result

    def call(self, op, **fields):
        return self.exchange('ok', True, op=op, fields=fields)

    def test_private_database_and_keys_not_accessible(self):
        self.child('files', paths=[str(self.f.f.path), str(self.f.root), str(self.keys)])
        self.assertEqual(self.call('read', token=self.f.f.token, tenant='a')['revision'], 1)
        self.f.assert_current(1)

    def test_login_write_read_logout(self):
        token = self.call('login', credential=self.f.f.keys['alice'])
        self.assertEqual(self.call('put', token=token, tenant='a',
            document=document('a'), expected_revision=1), 2)
        self.assertEqual(self.call('read', token=token, tenant='a')['revision'], 2)
        self.assertIsNone(self.call('logout', token=token))
        self.exchange('denied', False, op='read', fields=dict(token=token, tenant='a'))
        self.f.assert_current(5)

    def test_wrong_uid_before_audit(self):
        self.exchange('denied', False, uid=OTHER, op='read',
                      fields=dict(token=self.f.f.token, tenant='a'))
        self.f.assert_current(0)

    def test_wrong_tenant_and_invalid_session(self):
        self.exchange('denied', False, op='read', fields=dict(token=self.f.f.token, tenant='b'))
        self.exchange('denied', False, op='read', fields=dict(token='0'*64, tenant='a'))
        self.f.assert_current(2)

    def test_raw_unlisted_operation_and_extra_field(self):
        for request in (dict(op='checkpoint'), dict(op='read', token=self.f.f.token,
                        tenant='a', path='/tmp/untrusted')):
            self.exchange('raw', False, request=request)
        self.f.assert_current(0)

    def test_stale_portfolio_rejected(self):
        old = self.f.f.path.read_bytes()
        self.call('read', token=self.f.f.token, tenant='a')
        self.f.f.path.write_bytes(old)
        self.exchange('denied', False, op='read', fields=dict(token=self.f.f.token, tenant='a'))
        self.assertEqual(self.f.anchor.read()[0], 1)

    def test_pending_root_blocks_requests(self):
        with patch.object(self.f.anchor, '_finish_mutation', side_effect=OSError('lost')):
            self.exchange('denied', False, op='read',
                          fields=dict(token=self.f.f.token, tenant='a'))
        self.assertTrue(self.f.anchor.read()[2])
        self.exchange('denied', False, op='read', fields=dict(token=self.f.f.token, tenant='a'))
        self.assertTrue(self.f.anchor.read()[2])

    def test_no_service_and_same_uid_fail_closed(self):
        self.child('denied', op='read', fields=dict(token=self.f.f.token, tenant='a'))
        with self.assertRaises(PermissionError):
            PortfolioClient(self.sock, 0)
        with self.assertRaises(PermissionError):
            PortfolioServer(self.f.p, self.sock, 0)
        self.f.assert_current(0)

    def test_revision_conflict_is_audited(self):
        self.exchange('denied', False, op='put', fields=dict(token=self.f.f.token,
                      tenant='a', document=document('a'), expected_revision=0))
        self.assertEqual(self.call('read', token=self.f.f.token, tenant='a')['revision'], 1)
        self.f.assert_current(2)
