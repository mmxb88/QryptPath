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
        db=root/"registry.sqlite"; bills=root/"billing.sqlite"; key=os.urandom(32)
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
        replacement.close()
        with sqlite3.connect(db) as conn:
            history=state(conn,key)["history"]["windows"]
            assert len(history)==1 and history[0]["count"]==7
        assert snap()==baseline
        print("PASS restart stayed closed and retained the authenticated prior upload")
    print(f"wall_ms={1000*(time.monotonic()-t0):.3f}")
    print(f"max_rss_kib={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}")
if __name__=="__main__":
    lab()
