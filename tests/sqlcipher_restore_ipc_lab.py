"""R5.48 Linux lab: actual separate unprivileged client UID via exec.

Root is the test orchestrator/service only, not a deployment recommendation.
All keys and paths are synthetic. No network.
"""
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from qryptpath.msp_restore_anchor import RestoreAnchor
from qryptpath.msp_restore_anchor_ipc import AnchorServer, AnchorClient
import sqlcipher_restore_lab as restore_lab
from test_msp_portfolio import document

CLIENT = 65534
OTHER = 65533
CHILD = """
import json, os, socket, struct, sys
from pathlib import Path
from qryptpath.msp_restore_anchor_ipc import AnchorClient
from qryptpath.msp_cipher_restore import RestoreExternal
from qryptpath.msp_restore_anchor_ipc import IsolatedRestoreRegistry
p = json.loads(sys.argv[1])
assert os.geteuid() == p['uid']
if p['mode'] == 'filesystem':
    for path in p['private']:
        try:
            Path(path).read_bytes()
        except PermissionError:
            continue
        raise AssertionError('private data exposed')
    sys.exit(0)
if p['mode'] == 'malformed':
    with socket.socket(socket.AF_UNIX) as s:
        s.connect(p['socket'])
        s.sendall(struct.pack('!I', 4097))
        s.recv(64)
    sys.exit(0)
try:
    c = AnchorClient(p['socket'], p['service'])
    ctx = bytes.fromhex(p['context'])
    if p['mode'] == 'restore':
        f = p['restore']
        ext = RestoreExternal(f['external'], f['identity'],
            bytes.fromhex(f['client']), bytes.fromhex(f['service_key']))
        reg = IsolatedRestoreRegistry(f['policy'], ext, bytes.fromhex(f['registry']),
                                      anchor_client=c)
        result = reg.restore_cipher(f['data'], f['receipts'], f['name'], f['out'],
            'restored.db', *[bytes.fromhex(f[k]) for k in ('state','storage','backup','receipt')],
            ctx, p['checkpoint'])
        assert result['restore_executed'] and not result['runtime_authorized']
    else:
        with c.guard(ctx, p['checkpoint']):
            if p['mode'] == 'disconnect':
                os._exit(0)
            if p['mode'] == 'exception':
                raise RuntimeError('synthetic local failure')
    if p['mode'] in ('denied','exception'):
        raise AssertionError('expected refusal')
except (OSError, EOFError, RuntimeError):
    if p['mode'] not in ('denied','exception'):
        raise
"""


class IPCLab(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0, 'root test orchestrator required')
        f = restore_lab.RestoreLab('test_exact_encrypted_restore')
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.f = f
        self.p = f.f.f.f
        self.cp = f.f.f.cp
        self.context = f.f.f.context
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.base.chmod(0o755)
        self.private = self.base/'private'
        self.private.mkdir(mode=0o700)
        self.public = self.base/'socket'
        self.public.mkdir(mode=0o711)
        self.sock = self.public/'anchor.sock'
        self.key = secrets.token_bytes(32)
        self.root = self.private/'root.db'
        self.secret = self.private/'service.key'
        self.secret.write_bytes(self.key)
        self.secret.chmod(0o600)
        self.anchor = RestoreAnchor.provision(self.root, f.f.identity, f.f.client,
            self.key, self.p.path, self.p.a, self.p.s, self.context, self.cp)
        self.server = AnchorServer(self.anchor, self.sock, CLIENT)

    def child(self, mode, *, uid=CLIENT, checkpoint=None, **extra):
        payload = dict(mode=mode, uid=uid, service=0, socket=str(self.sock),
                       context=self.context.hex(), checkpoint=self.cp if checkpoint is None else checkpoint)
        payload.update(extra)
        r = subprocess.run([sys.executable, '-c', CHILD, json.dumps(payload)],
            user=uid, group=uid, extra_groups=[], capture_output=True, text=True, timeout=20)
        self.assertEqual(r.returncode, 0, r.stdout+r.stderr)

    def exchange(self, mode, *, accepted, **kw):
        outcomes = []
        errors = []
        def worker(listener):
            try:
                outcomes.append(self.server.serve_once(listener))
            except BaseException as exc:
                errors.append(exc)
        with self.server.listen() as listener:
            listener.settimeout(15)
            thread = threading.Thread(target=worker, args=(listener,), daemon=True)
            thread.start()
            try:
                self.child(mode, **kw)
            finally:
                thread.join(16)
            self.assertFalse(thread.is_alive())
        self.assertFalse(errors, errors)
        self.assertEqual(outcomes, [accepted])

    def test_real_uid_and_private_files(self):
        self.child('filesystem', private=[str(self.root), str(self.secret)])
        self.exchange('ok', accepted=True)
        self.assertEqual(self.anchor.read()[0], 1)
        self.assertFalse(self.anchor.read()[2])

    def test_wrong_uid_before_claim(self):
        before = self.anchor.read()
        self.exchange('denied', accepted=False, uid=OTHER)
        self.assertEqual(self.anchor.read(), before)

    def test_stale_checkpoint_denied(self):
        self.p.p.put(self.p.token, 'a', document('a'), 1)
        new = self.p.checkpoint()
        self.anchor.advance(self.p.path, self.p.a, self.p.s, self.context, self.cp, new)
        before = self.anchor.read()
        self.exchange('denied', accepted=False)
        self.assertEqual(self.anchor.read(), before)
        self.exchange('ok', accepted=True, checkpoint=new)

    def test_disconnect_leaves_durable_pending(self):
        self.exchange('disconnect', accepted=False)
        self.anchor = RestoreAnchor(self.root, self.f.f.identity, self.f.f.client, self.key)
        self.server = AnchorServer(self.anchor, self.sock, CLIENT)
        before = self.anchor.read()
        self.assertTrue(before[2])
        self.exchange('denied', accepted=False)
        self.assertEqual(self.anchor.read(), before)

    def test_exception_leaves_pending(self):
        self.exchange('exception', accepted=False)
        self.assertTrue(self.anchor.read()[2])

    def test_invalid_frame_no_claim(self):
        before = self.anchor.read()
        self.exchange('malformed', accepted=False)
        self.assertEqual(self.anchor.read(), before)

    def test_same_uid_and_existing_socket_refused(self):
        with self.assertRaises(PermissionError):
            AnchorServer(self.anchor, self.sock, 0)
        with self.assertRaises(PermissionError):
            AnchorClient(self.sock, 0)
        self.sock.write_text('existing')
        with self.assertRaises(OSError):
            with self.server.listen():
                self.fail('overwritten')
        self.assertEqual(self.sock.read_text(), 'existing')

    def test_no_service_fails_closed(self):
        self.child('denied')
        self.assertEqual(self.anchor.read()[0], 0)

    def test_integrated_restore_from_separate_uid(self):
        self.f.published()
        f = self.f.f
        before = self.p.path.read_bytes()
        config = dict(external=str(f.ext.path), identity=f.identity,
            client=f.client.hex(), service_key=f.service.hex(), policy=str(f.policy),
            registry=f.r.hex(), data=str(f.data), receipts=str(f.receipts),
            name=f.name, out=str(self.f.out), state=self.p.a.hex(), storage=self.p.s.hex(),
            backup=f.f.b.hex(), receipt=f.receipt.hex())
        # Give only the client tree to the unprivileged process, not the anchor.
        for path in [f.p, *f.p.rglob('*')]:
            os.chown(path, CLIENT, CLIENT)
        self.exchange('restore', accepted=True, restore=config)
        self.assertEqual((self.f.out/'restored.db').read_bytes(), before)
        self.assertEqual(self.p.path.read_bytes(), before)
        self.assertFalse(self.anchor.read()[2])
        self.assertEqual(self.anchor.read()[0], 1)
