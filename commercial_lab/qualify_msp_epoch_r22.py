"""Real loopback mTLS for the R3 data plane, with synthetic billing policy evidence."""
import hashlib
import os
from pathlib import Path
import resource
import sqlite3
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from commercial_lab import msp_cbom_r3 as m
from commercial_lab.entitlements import Binding, Evidence
from commercial_lab.local_access import LocalAccess
from commercial_lab.reconciliation import begin,finish,invalidate_account
from commercial_lab.msp_native_aggregate_r2 import state

def crash_and_epoch(db, key, gate, pki, latest, upload, status, now, primary):
    """Dispatch actual writer in child, then force termination at a tracked boundary."""
    import signal,select
    from commercial_lab.webhook_inbox import receive
    from commercial_lab.test_webhook_inbox import payload,header,SECRET
    collector=m.pin_file(pki/"windows.pem")
    def epoch():
        with sqlite3.connect(db) as c:
            return c.execute("SELECT generation FROM reconciliation WHERE account=? AND tenant=?",
                             (primary.account,primary.tenant)).fetchone()[0]
    g=epoch()
    raw=payload(account=primary.account,id="evt_r22_atomic")
    sig=header(raw,now)
    def deliver():
        return receive(db,raw,sig,SECRET,account=primary.account,now=now)
    assert deliver()["inserted"] and epoch()==g+1
    assert not deliver()["inserted"] and epoch()==g+1
    assert m.dispatch(db,key,None,collector,dict(upload,sequence=2),access=gate,clock=lambda:now)["outcome"]=="refused"
    print("PASS signed lab notice increments durable organisation generation once; duplicate no increment")
    latest()
    before=epoch()
    def receive_with_writer_lock():
        c=sqlite3.connect(db,timeout=3)
        try:
            c.execute("BEGIN IMMEDIATE")
            entered=threading.Event()
            def invalidate():
                entered.set()
                invalidate_account(db,account=primary.account)
            with ThreadPoolExecutor(max_workers=1) as worker:
                f=worker.submit(invalidate)
                try:
                    assert entered.wait(2)
                    time.sleep(.04)
                    assert not f.done()
                    assert gate.in_commit(c,authenticated_tenant=primary.tenant,service="fleet-supervision")["generation"]==before
                    c.commit()
                    f.result(timeout=5)
                finally:
                    if c.in_transaction:c.rollback()
        finally:c.close()
    receive_with_writer_lock()
    assert epoch()==before+1 and not gate.check(authenticated_tenant=primary.tenant,service="fleet-supervision")["allowed"]
    print("PASS invalidation waits for same-file SQLite write reservation and orders after release")
    latest()
    wire=dict(upload,sequence=2,count=9)
    def boundary(role):
        rx,tx=os.pipe()
        pid=os.fork()
        if pid==0:
            os.close(rx)
            try:
                def pause(signal_byte):
                    os.write(tx,signal_byte)
                    time.sleep(15)
                    os._exit(69)
                if role=="before":
                    connect=sqlite3.connect
                    class PauseAfterUpdate(sqlite3.Connection):
                        def execute(self, sql, parameters=()):
                            cursor=super().execute(sql,parameters)
                            if sql.startswith("UPDATE sealed SET body="):
                                assert self.in_transaction
                                pause(b"B")
                            return cursor
                    def local_connection(*args,**kwargs):
                        return connect(*args,**kwargs,factory=PauseAfterUpdate)
                    m.sqlite3.connect=local_connection
                result=m.dispatch(db,key,None,collector,wire,access=gate,clock=lambda:now)
                if result["outcome"]!="committed":os._exit(70)
                pause(b"C")
            except BaseException:os._exit(71)
        os.close(tx)
        try:
            assert select.select([rx],[],[],5)[0] and os.read(rx,1)==(b"B" if role=="before" else b"C")
        finally:
            os.close(rx)
            try:os.kill(pid,signal.SIGKILL)
            except ProcessLookupError:pass
            got,rc=os.waitpid(pid,0)
        assert got==pid and os.waitstatus_to_exitcode(rc)==-signal.SIGKILL
    r=dict(status,sequence=2,receipt=hashlib.sha256(m.canonical(wire)).hexdigest())
    boundary("before")
    assert m.dispatch(db,key,None,collector,r,access=gate,clock=lambda:now)["outcome"]=="unknown"
    print("PASS real SIGKILL after SQL UPDATE before COMMIT leaves no receipt")
    boundary("after")
    assert m.dispatch(db,key,None,collector,r,access=gate,clock=lambda:now)["outcome"]=="committed"
    assert m.dispatch(db,key,None,collector,wire,access=gate,clock=lambda:now)["outcome"]=="sequence-refused"
    print("PASS real SIGKILL after COMMIT before acknowledgement; same receipt recovered once")

def lab():
    os.umask(0o077)
    t0=time.monotonic()
    with tempfile.TemporaryDirectory(prefix="qrypt-r20-unit-") as td:
        root=Path(td)
        def openssl(*args):
            subprocess.run(["openssl",*args],cwd=root,stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL,check=True,timeout=6)
        openssl("req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1",
                "-nodes","-days","1","-subj","/CN=QryptPath private R20 CA",
                "-keyout","ca.key","-out","ca.pem","-addext","basicConstraints=critical,CA:true")
        for name in ("server","windows","debian","reader","other"):
            openssl("req","-newkey","ec","-pkeyopt","ec_paramgen_curve:prime256v1","-nodes",
                    "-subj","/CN="+name,"-out",name+".csr","-keyout",name+".key")
            ext=("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" if name=="server"
                 else "extendedKeyUsage=clientAuth\n")
            (root/"extensions").write_text(ext)
            openssl("x509","-req","-in",name+".csr","-CA","ca.pem","-CAkey","ca.key",
                    "-CAcreateserial","-days","1","-extfile","extensions","-out",name+".pem")
        db=root/"registry.sqlite"; bills=db; key=os.urandom(32)
        m.provision(db,root,key)
        now=int(time.time()); clock=lambda:now
        price={"professional":"price_lab_pro","msp":"price_lab_msp"}
        a=Binding("acct_r20_lab","lab-a","cus_lab_a","sub_lab_a",price["msp"])
        b=Binding("acct_r20_lab","lab-b","cus_lab_b","sub_lab_b",price["professional"])
        def access():
            return LocalAccess(bills,account=a.account,bindings=[a,b],prices=price,
                               stop=threading.Event(),clock=clock)
        def latest():
            for bind in (a,b):
                g=begin(bills,bind,now=now)
                e=Evidence(bind.account,bind.tenant,bind.customer,bind.subscription,bind.price,
                           False,"active",1,now-2,now+200,now,True,False,False,False)
                finish(bills,bind,g,e,now=now)
        latest()
        gate=access()
        other=root/"foreign.sqlite"; other.touch()
        try:gate.prepare_colocated(other)
        except ValueError:print("PASS split billing and registry commit domains refused")
        else:raise AssertionError("split domains admitted")
        read=dict(schema=m.SCHEMA,op="read")
        upload=dict(schema=m.SCHEMA,op="upload",scope="windows-store",sequence=1,observed_at=now,
                    status="complete",level="aggregate",local_generation=1,count=7)
        receipt=hashlib.sha256(m.canonical(upload)).hexdigest()
        status=dict(schema=m.SCHEMA,op="status",sequence=1,receipt=receipt)
        def snap():
            with sqlite3.connect(db) as conn:
                return conn.execute("SELECT body FROM sealed WHERE id=1").fetchone()[0]
        def wait(marker):
            until=time.monotonic()+4
            while time.monotonic()<until:
                if marker.exists() and marker.stat().st_size:
                    return int(marker.read_text())
                time.sleep(.015)
            raise RuntimeError("listener did not become ready")
        sealed_before=snap()
        marker=root/"ready"
        with ThreadPoolExecutor(max_workers=1) as pool:
            job=pool.submit(m.endpoint,db,key,None,root,marker,11,access=gate)
            port=wait(marker)
            def call(who,req,outcome):
                result=m.client(root,who,port,req)
                assert result["outcome"]==outcome,(who,outcome,result["outcome"])
                assert result["tls"]=="TLSv1.3"
                return result

            call("reader",read,"refused")
            print("PASS process starts closed despite stored evidence")
            gate.open()
            assert gate.check(authenticated_tenant="lab-b",service="managed-reports")["allowed"]
            call("other",read,"refused")
            print("PASS Professional paid reports policy cannot read MSP CBOM via real mTLS")
            call("reader",read,"report")
            call("windows",read,"refused")
            call("reader",upload,"refused")
            assert snap()==sealed_before
            print("PASS allowed MSP reader; collector read and reader upload refused")
            call("windows",upload,"committed")
            assert snap()!=sealed_before
            call("windows",status,"committed")
            print("PASS paid MSP collector committed one upload and verified receipt")
            baseline=snap()
            original=m.consolidated
            def revoke_after_build(*args):
                response=original(*args)
                invalidate_account(bills,account=a.account)
                return response
            with patch.object(m,"consolidated",revoke_after_build):
                result=call("reader",read,"refused")
                assert set(result)=={"outcome","tls"}
            print("PASS invalidation during CBOM construction suppressed the response")
            call("reader",read,"refused")
            call("windows",dict(upload,sequence=2),"refused")
            call("windows",status,"refused")
            assert snap()==baseline
            print("PASS revoked reader and agent denied without altering encrypted inventory")
            job.result(timeout=6)
        gate.close()
        latest()
        replacement=access()
        marker=root/"restart"
        with ThreadPoolExecutor(max_workers=1) as pool:
            job=pool.submit(m.endpoint,db,key,None,root,marker,2,access=replacement)
            port=wait(marker)
            assert m.client(root,"reader",port,read)["outcome"]=="refused"
            replacement.open()
            after=m.client(root,"reader",port,read)
            assert after["outcome"]=="report"
            job.result(timeout=6)
        with sqlite3.connect(db) as conn:
            history=state(conn,key)["history"]["windows"]
            assert len(history)==1 and history[0]["count"]==7
        assert snap()==baseline
        print("PASS restart stayed closed and retained the authenticated prior upload")
        crash_and_epoch(db,key,replacement,root,latest,upload,status,now,a)
        replacement.close()
    print(f"wall_ms={1000*(time.monotonic()-t0):.3f}")
    print(f"max_rss_kib={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}")
if __name__=="__main__":
    lab()
