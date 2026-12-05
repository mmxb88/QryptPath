"""Real non-root service and client UIDs; synthetic authority data only."""
import concurrent.futures
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest

S='1'*64
T='2'*64
A='a'*64
B='b'*64
C='c'*64
SERVICE=65533
CLIENT=65534
OTHER=65532
DENIED=65531
SERVER="""import sys
from pathlib import Path
from qryptpath.msp_witness_authority_ipc import WitnessStore,WitnessServer
p=Path(sys.argv[1]); key=b'W'*32
entries={'1'*64:'a'*64,'2'*64:'a'*64}
store=WitnessStore.provision(p/'private'/'witness.db',key,entries) if sys.argv[2]=='new' else WitnessStore(p/'private'/'witness.db',key,set(entries))
server=WitnessServer(store,p/'socket'/'witness.sock',{'1'*64:65534,'2'*64:65532})
with server.listen() as sock:
    while True: server.serve_once(sock)
"""
CLIENT_CODE="""import sys,json
from pathlib import Path
from qryptpath.msp_witness_authority_ipc import WitnessClient
p=Path(sys.argv[1]); c=WitnessClient(p/'socket'/'witness.sock',65533)
op,scope=sys.argv[2:4]
try:
    if op=='read': result=c.read(scope)
    elif op=='advance': result=c.advance(scope,(int(sys.argv[4]),sys.argv[5]),sys.argv[6])
    elif op=='enroll': result=c.enroll(scope,sys.argv[4])
    else: raise RuntimeError('invalid test operation')
    print(json.dumps(result))
except (ValueError,OSError,EOFError):
    sys.exit(7)
"""


class AuthorityLab(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(),0,'root laboratory orchestrator required')
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.p=Path(self.temp.name)
        self.p.chmod(0o755)
        for name,mode in [('private',0o700),('socket',0o755)]:
            d=self.p/name; d.mkdir(mode=mode)
            os.chown(d,SERVICE,SERVICE); d.chmod(mode)
        self.process=None
        self.addCleanup(self.stop)
        self.start('new')

    def start(self,mode):
        self.process=subprocess.Popen([sys.executable,'-c',SERVER,str(self.p),mode],
            user=SERVICE,group=SERVICE,extra_groups=[],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(200):
            if (self.p/'socket'/'witness.sock').is_socket(): return
            if self.process.poll() is not None:
                self.fail(self.process.stderr.read().decode())
            time.sleep(.02)
        self.fail('authority socket not ready')

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try: self.process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.process.kill(); self.process.wait()
            self.process.stderr.close(); self.process=None
        sock=self.p/'socket'/'witness.sock'
        if sock.is_socket(): sock.unlink()

    def call(self,uid,op,scope,*args):
        import json
        r=subprocess.run([sys.executable,'-c',CLIENT_CODE,str(self.p),op,scope,*map(str,args)],
            user=uid,group=uid,extra_groups=[],capture_output=True,text=True,timeout=12)
        if r.returncode==7: return None
        self.assertEqual(r.returncode,0,r.stderr)
        return json.loads(r.stdout)

    def test_exact_cas_and_restart(self):
        self.assertEqual(self.call(CLIENT,'read',S),[0,A])
        self.assertEqual(self.call(CLIENT,'advance',S,0,A,B),[1,B])
        self.stop(); self.start('existing')
        self.assertEqual(self.call(CLIENT,'read',S),[1,B])
        self.assertIsNone(self.call(CLIENT,'advance',S,0,A,C))

    def test_scope_and_uid_denials(self):
        self.assertIsNone(self.call(OTHER,'read',S))
        self.assertIsNone(self.call(CLIENT,'advance',T,0,A,B))
        self.assertIsNone(self.call(DENIED,'read',S))
        self.assertEqual(self.call(OTHER,'read',T),[0,A])
        self.assertEqual(self.call(CLIENT,'read',S),[0,A])

    def test_private_database_actual_uid(self):
        code="import pathlib,sys; pathlib.Path(sys.argv[1]).read_bytes()"
        for uid in (CLIENT,OTHER,DENIED):
            r=subprocess.run([sys.executable,'-c',code,str(self.p/'private'/'witness.db')],
                user=uid,group=uid,extra_groups=[],capture_output=True,text=True)
            self.assertNotEqual(r.returncode,0)
            self.assertIn('PermissionError',r.stderr)

    def test_concurrent_exact_cas(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures=[pool.submit(self.call,CLIENT,'advance',S,0,A,d) for d in (B,C)]
            values=[f.result() for f in futures]
        self.assertEqual(values.count(None),1)
        winner=next(v for v in values if v is not None)
        self.assertEqual(self.call(CLIENT,'read',S),winner)

    def test_no_enrollment_or_same_digest(self):
        self.assertIsNone(self.call(CLIENT,'enroll',S,B))
        self.assertIsNone(self.call(CLIENT,'advance',S,0,A,A))
        self.assertEqual(self.call(CLIENT,'read',S),[0,A])

    def test_tampered_row_refused(self):
        with sqlite3.connect(self.p/'private'/'witness.db') as db:
            db.execute('UPDATE witness SET digest=? WHERE scope=?',(B,S))
        self.assertIsNone(self.call(CLIENT,'read',S))
        self.assertIsNone(self.call(OTHER,'read',T))

    def test_missing_service_refused(self):
        self.stop()
        self.assertIsNone(self.call(CLIENT,'read',S))

    def test_provision_never_overwrites(self):
        self.assertEqual(self.call(CLIENT,'advance',S,0,A,B),[1,B])
        self.stop()
        r=subprocess.run([sys.executable,'-c',SERVER,str(self.p),'new'],
            user=SERVICE,group=SERVICE,extra_groups=[],capture_output=True,text=True,timeout=10)
        self.assertNotEqual(r.returncode,0)
        self.assertIn('FileExistsError',r.stderr)
        self.start('existing')
        self.assertEqual(self.call(CLIENT,'read',S),[1,B])

    def test_lost_reply_does_not_undo_advance(self):
        code="""import socket,sys
from qryptpath.msp_restore_anchor_ipc import _send
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
    conn.connect(sys.argv[1])
    _send(conn,{'op':'advance','scope':'1'*64,'expected':[0,'a'*64],'digest':'b'*64})
    conn.shutdown(socket.SHUT_RD)
"""
        r=subprocess.run([sys.executable,'-c',code,str(self.p/'socket'/'witness.sock')],
            user=CLIENT,group=CLIENT,extra_groups=[],capture_output=True,text=True,timeout=10)
        self.assertEqual(r.returncode,0,r.stderr)
        self.assertEqual(self.call(CLIENT,'read',S),[1,B])
        self.assertIsNone(self.call(CLIENT,'advance',S,0,A,B))


if __name__=='__main__':
    unittest.main()
