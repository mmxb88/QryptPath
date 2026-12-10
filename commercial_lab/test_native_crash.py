"""Native Linux SIGKILL and restart; synthetic provider, real process/SQLite/lock."""
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from commercial_lab.entitlements import Binding
from commercial_lab.reconciliation import authorize

NOW=1800000000
ACCOUNT="acct_crash_lab"
PRICES={"professional":"price_pro_lab","msp":"price_msp_lab"}
B=Binding(ACCOUNT,"tenant_a","cus_lab","sub_lab",PRICES["professional"])

CHILD=r'''
import json
from pathlib import Path
import sys
import threading
import time
from commercial_lab.private_launch import workspace
from commercial_lab.local_service import run_local
from commercial_lab.entitlements import Evidence
from commercial_lab.local_access import LocalAccess
root=Path(sys.argv[1])
mode=sys.argv[2]
now=1800000000 if mode=="first" else 1800000011
prices={"professional":"price_pro_lab","msp":"price_msp_lab"}
stop=threading.Event()
def mark(name,value):
    tmp=root/(name+".tmp")
    tmp.write_text(json.dumps(value),encoding="utf-8")
    tmp.replace(root/name)
with workspace(root) as cfg:
    b=cfg["bindings"][0]
    class Adapter:
        account=b.account
        livemode=False
        def fetch(self,binding):
            return Evidence(binding.account,binding.tenant,binding.customer,
                binding.subscription,binding.price,False,"active",1,now-100,
                now+1000,now,True,False,False,False)
    gate=LocalAccess(cfg["database"],account=b.account,bindings=[b],
                    prices=prices,stop=stop,clock=lambda:now)
    mark(mode+"-closed",gate.check(authenticated_tenant=b.tenant,service="managed-reports")["allowed"])
    gate.close()
    holder={}
    def access_ready(g):
        holder["gate"]=g
        mark(mode+"-startup",g.check(authenticated_tenant=b.tenant,service="managed-reports")["allowed"])
    def ready(address):
        mark(mode+"-address",address)
    def observe():
        end=time.monotonic()+8
        while time.monotonic()<end and not stop.is_set():
            g=holder.get("gate")
            if g is not None and g.check(authenticated_tenant=b.tenant,service="managed-reports")["allowed"]:
                mark(mode+"-granted",True)
                if mode=="restart":stop.set()
                return
            time.sleep(.01)
        stop.set()
    monitor=threading.Thread(target=observe,daemon=True)
    monitor.start()
    cfg["adapter"]=Adapter()
    cfg["port"]=0
    run_local(**cfg,stop=stop,clock=lambda:now,interval=.02,
              access_prices=prices,on_access_ready=access_ready,on_ready=ready)
    monitor.join(2)
'''

@unittest.skipUnless(sys.platform.startswith("linux"),"requires native Linux SIGKILL and flock")
class CrashTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.root.chmod(0o700)
        self.db=self.root/"billing.sqlite"
        config=dict(account=ACCOUNT,prices=PRICES,port=8765,
                    bindings=[dict(tenant=B.tenant,customer=B.customer,subscription=B.subscription,price=B.price)])
        for name,data in (("config.json",json.dumps(config)),
                          ("stripe-read.key","rk_test_synthetic123"),
                          ("webhook.secret","whsec_synthetic_only_123456789")):
            f=self.root/name
            f.write_text(data,encoding="utf-8")
            f.chmod(0o600)
    def spawn(self,mode):
        p=subprocess.Popen([sys.executable,"-B","-c",CHILD,str(self.root),mode],
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def cleanup():
            if p.poll() is None:p.kill()
            p.wait(timeout=5)
        self.addCleanup(cleanup)
        return p
    def read_marker(self,p,name):
        end=time.monotonic()+10
        f=self.root/name
        while time.monotonic()<end:
            if f.exists():return json.loads(f.read_text(encoding="utf-8"))
            if p.poll() is not None:self.fail("child exited before "+name)
            time.sleep(.02)
        self.fail("child did not produce "+name)
    def cached_allowed(self,now=NOW):
        return authorize(self.db,B,account=ACCOUNT,tenant=B.tenant,prices=PRICES,
                         service="managed-reports",now=now)["allowed"]
    def test_sigkill_releases_listener_and_lock_restart_requires_fresh_grant(self):
        first=self.spawn("first")
        self.assertFalse(self.read_marker(first,"first-closed"))
        self.assertFalse(self.read_marker(first,"first-startup"))
        address=self.read_marker(first,"first-address")
        self.assertTrue(self.read_marker(first,"first-granted"))
        self.assertTrue(self.cached_allowed())
        os.kill(first.pid,signal.SIGKILL)
        self.assertEqual(first.wait(timeout=5),-signal.SIGKILL)
        with self.assertRaises(OSError):
            socket.create_connection(tuple(address),timeout=.5)
        # SIGKILL bypasses finally: the database alone still has fresh evidence.
        self.assertTrue(self.cached_allowed())
        second=self.spawn("restart")
        self.assertFalse(self.read_marker(second,"restart-closed"))
        self.assertFalse(self.read_marker(second,"restart-startup"))
        self.assertTrue(self.read_marker(second,"restart-granted"))
        self.assertEqual(second.wait(timeout=10),0)
        self.assertFalse(self.cached_allowed(NOW+11))

if __name__=="__main__":unittest.main()
