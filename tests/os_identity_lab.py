"""Explicit Linux root-only synthetic lab, not part of ordinary unit discovery."""
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from qryptpath.msp_external_store import PersistentExternal

SERVICE = r'''
import json, os, socket, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from qryptpath.msp_external_store import PersistentExternal
from qryptpath.msp_external_channel import serve
assert os.getuid() == os.geteuid() == 65534 and os.getgroups() == []
p = Path(sys.argv[2])
identity, client, service, channel, session = json.loads((p/'secret.json').read_text())
store = PersistentExternal(p/'root.db', identity, bytes.fromhex(client), bytes.fromhex(service))
with socket.socket(fileno=int(sys.argv[3])) as s:
    with s.makefile('rb') as r, s.makefile('wb') as w:
        serve(r, w, store, bytes.fromhex(channel), session)
'''
CLIENT = r'''
import json, os, socket, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from qryptpath.msp_external_deadline import DeadlineChannel
assert os.getuid() == os.geteuid() == 1 and os.getgroups() == []
p = Path(sys.argv[2])
channel, session, old, new = json.load(sys.stdin)
for name in ('secret.json', 'root.db'):
    for flags in (os.O_RDONLY, os.O_WRONLY):
        try: fd = os.open(p/name, flags)
        except PermissionError: continue
        os.close(fd)
        raise AssertionError('unexpected file access: '+name)
    print('DENIED read/write '+name, flush=True)
try: os.kill(int(sys.argv[4]), 0)
except PermissionError: print('DENIED signal permission', flush=True)
else: raise AssertionError('unexpected signal permission')
c = DeadlineChannel(socket.socket(fileno=int(sys.argv[3])), bytes.fromhex(channel), session)
try:
    assert c.read() == (0, old, False)
    ticket = c.claim(c.read())
    c.finish(ticket, new)
    assert c.read() == (1, new, False)
    print('PASS authenticated CAS across distinct UIDs', flush=True)
finally: c.close()
'''


def main():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise SystemExit('requires explicit Linux root test fixture')
    repo = str(Path(__file__).resolve().parents[1])
    identity, client, service, channel, session, old, new = [secrets.token_hex(32) for _ in range(7)]
    with tempfile.TemporaryDirectory(prefix='qryptpath-os-lab-') as tmp:
        p = Path(tmp); p.chmod(0o755)
        private = p/'private'; private.mkdir(mode=0o700)
        root = private/'root.db'
        store = PersistentExternal.initialize(root, identity, bytes.fromhex(client), bytes.fromhex(service), old)
        cfg = private/'secret.json'
        cfg.write_text(json.dumps([identity,client,service,channel,session])); cfg.chmod(0o600)
        for path in (private,root,cfg): os.chown(path,65534,65534)
        assert root.stat().st_mode & 0o777 == 0o600
        a,b = socket.socketpair()
        env = {'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'}
        with a,b:
            worker = subprocess.Popen([sys.executable,'-I','-B','-c',SERVICE,repo,str(private),str(a.fileno())],
                user=65534,group=65534,extra_groups=[],pass_fds=(a.fileno(),),env=env,
                stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            a.close()
            try:
                result = subprocess.run([sys.executable,'-I','-B','-c',CLIENT,repo,str(private),str(b.fileno()),str(worker.pid)],
                    user=1,group=1,extra_groups=[],pass_fds=(b.fileno(),),env=env,
                    input=json.dumps([channel,session,old,new]),text=True,capture_output=True,timeout=10)
                print(result.stdout,end='')
                if result.returncode: raise RuntimeError(result.stderr)
                b.close()
                _,err = worker.communicate(timeout=5)
                if worker.returncode: raise RuntimeError(err.decode())
                assert store.read() == (1,new,False)
                print('PASS independently reopened persistent state')
            finally:
                if worker.poll() is None: worker.kill()
                worker.communicate(timeout=5)
    print('PASS lab complete; no system account or permission policy modified')


if __name__ == '__main__':
    main()
