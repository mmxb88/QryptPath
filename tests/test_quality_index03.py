import io,json,os
from pathlib import Path
import subprocess,sys,tempfile,unittest
from qryptpath.offline_observation_register import ObservationRegister,encode
from qryptpath.quality_index_03 import QualityIndex
from qryptpath.tls_session_comparison_06 import content_digest

FINGERPRINT="a"*64
STAMP="2026-12-13T20:00:00Z"

def cert(oid):
    return encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
            dict(sha256=FINGERPRINT,public_key_oid=oid,signature_oid="1.2.840.10045.4.3.2")]))

def source(oid,padded=False):
    raw=cert(oid)
    return raw+b"\n" if padded else raw

def capture(tenant, signature, signature_id, category):
    r=dict(schema="qryptpath-tls-loopback-evidence-04",tenant=tenant,asset="gateway",context="lab",
           source="same-connection-openssl-handshake",protocol="TLSv1.3",capture_id="c"*32,
           endpoint={"host":"127.0.0.1","port":2000},observed_at=STAMP,group_id=4588,
           group="X25519MLKEM768",group_classification="hybrid-pqc-group-observed",
           handshake_signature=signature,handshake_signature_id=signature_id,
           handshake_signature_classification=category,leaf_certificate_signature_oid="1.2.840.10045.4.3.2",
           leaf_sha256=FINGERPRINT)
    r["capture_sha256"]=content_digest(r)
    return encode(r)

class IndexTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"one.db"
        self.idx=QualityIndex(self.path,"scope",create=True,authorized=True)
        self.addCleanup(self.idx.close)

    def add(self,raw,machine="machine",fleet="fleet"):
        return self.idx.add_source(fleet,machine,raw,tenant="scope",authorized=True)

    def test_overlapping_registers_keep_all_source_digests(self):
        a=ObservationRegister("scope")
        b=ObservationRegister("scope")
        c=cert("1.2.840.113549.1.1.1")
        d=c+b"\n"
        for r,raw in ((a,c),(b,d)):
            r.add("machine",raw,authorized=True)
        self.assertEqual(self.idx.add_register("fleet",a.serialize(),authorized=True),1)
        self.assertEqual(self.idx.add_register("fleet",b.serialize(),authorized=True),0)
        self.assertEqual(self.idx.add_register("fleet",a.serialize(),authorized=True),0)
        records=self.idx.related_certificate(FINGERPRINT)
        self.assertEqual(len(records),1)
        self.assertEqual({self.idx.source_bytes(x,authorized=True) for x in records[0]["sources"]},{c,d})
        self.assertEqual(self.idx.add_register("other-fleet",a.serialize(),authorized=True),1)
        self.assertEqual(self.idx.counts(),dict(observation=2,source=2,imported=3,provenance=3))

    def test_tenant_and_consent_guards(self):
        with self.assertRaises(PermissionError):
            self.idx.add_source("f","m",cert("1.2.3"),tenant="scope")
        with self.assertRaisesRegex(ValueError,"tenant"):
            self.idx.add_source("f","m",cert("1.2.3"),tenant="different",authorized=True)
        with self.assertRaisesRegex(ValueError,"tenant"):
            QualityIndex(self.path,"different",authorized=True)
        other=ObservationRegister("different")
        other.add("machine",cert("1.2.3"),authorized=True)
        with self.assertRaisesRegex(ValueError,"scope"):
            self.idx.add_register("fleet",other.serialize(),authorized=True)

    def test_multi_machine_conflict_freshness_and_partial_tls(self):
        self.add(cert("1.2.840.113549.1.1.1"),"a")
        self.add(cert("1.2.840.10045.2.1"),"b")
        tls=capture("scope","ecdsa_secp256r1_sha256",0x0403,"classical-signature-observed")
        self.idx.add_tls_capture("fleet","a",tls,as_of=STAMP,authorized=True)
        decisions=self.idx.certificate_decisions(FINGERPRINT,as_of="2026-12-13T20:00:10Z")["decisions"]
        self.assertEqual([r["state"] for r in decisions],["conflict","partial","verify"])
        self.assertEqual({e["machine"] for e in decisions[0]["evidence"]},{"fleet/a","fleet/b"})
        stale=self.idx.certificate_decisions(FINGERPRINT,as_of="2026-12-14T20:00:01Z")["decisions"]
        self.assertIn("stale",[r["state"] for r in stale])
        self.assertNotIn("partial",[r["state"] for r in stale])
        self.assertFalse(any("attested" in r["detail"].get("provenance","") for r in self.idx.related_certificate(FINGERPRINT)))

    def test_tampered_capture_refused(self):
        d=json.loads(capture("scope","ecdsa_secp256r1_sha256",0x0403,"classical-signature-observed"))
        d["leaf_sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"changed capture"):
            self.idx.add_tls_capture("fleet","a",encode(d),as_of=STAMP,authorized=True)
        self.assertEqual(self.idx.counts()["observation"],0)

    def test_ssh_claim_remains_imported_and_unverified(self):
        from qryptpath.ssh_evidence_v1 import METHODS,VERSION
        batch=[dict(schema=VERSION,tenant="scope",asset="gw",context="lab",collector="lab",
               source="negotiation",method=METHODS["negotiation"],observed_at=STAMP,
               extract="debug1: kex: algorithm: mlkem768x25519-sha256")]
        self.assertEqual(self.idx.add_ssh_batch("f","m",encode(batch),as_of=STAMP,authorized=True),1)
        self.assertEqual(self.idx.find("ssh-import","gw")[0]["detail"]["provenance"],"caller-supplied-unverified")

    def test_library_names_shared_without_installation_inference(self):
        for app in ("one","two"):
            raw=encode(dict(schema="qryptpath-process-crypto-mappings-1",application=app,total=1,
                       rows=[dict(library="libssl.so.3",deleted=False)]))
            self.add(raw)
        details=self.idx.shared_library_name("libssl.so.3")
        self.assertEqual({x["identity"] for x in details},{"one:libssl.so.3","two:libssl.so.3"})
        self.assertTrue(all("version" not in x["detail"] for x in details))

    def test_export_rehydrates_sources_and_has_completion_marker(self):
        self.add(cert("1.2.840.113549.1.1.1"))
        out=io.BytesIO()
        self.assertEqual(self.idx.export_evidence(out,authorized=True),1)
        h,row,tail=[json.loads(x) for x in out.getvalue().splitlines()]
        self.assertEqual(h["tenant"],"scope")
        self.assertEqual(self.idx.source_bytes(row["sources"][0],authorized=True),cert("1.2.840.113549.1.1.1"))
        self.assertEqual(tail,dict(complete=True,rows=1))
        class Broken:
            def __init__(self):
                self.parts=[]
            def write(self, data):
                if len(self.parts):
                    raise OSError("simulated disk error")
                self.parts.append(data)
        failing=Broken()
        with self.assertRaises(OSError):
            self.idx.export_evidence(failing,authorized=True)
        self.assertNotIn(b'"complete":true',b''.join(failing.parts))

    def test_process_interrupt_before_and_after_commit(self):
        prog="""import os,sys
from pathlib import Path
from qryptpath.quality_index_03 import QualityIndex
from test_quality_index03 import cert
with QualityIndex(Path(sys.argv[1]),'scope',authorized=True) as q:
    if sys.argv[2]=='before':
        real=q._ingest
        def partial(*args):
            real(*args)
            os._exit(79)
        q._ingest=partial
    q.add_source('fleet','other',cert('1.2.840.10045.2.1'),tenant='scope',authorized=True)
    os._exit(79)
"""
        self.add(cert("1.2.840.113549.1.1.1"))
        for stage,want in (("before",1),("after",2)):
            self.idx.close()
            p=subprocess.run([sys.executable,"-c",prog,str(self.path),stage],check=False,timeout=8)
            self.assertEqual(p.returncode,79)
            self.idx=QualityIndex(self.path,"scope",authorized=True)
            self.addCleanup(self.idx.close)
            self.assertEqual(self.idx.counts()["observation"],want)
            self.assertEqual(self.idx.db.execute("PRAGMA integrity_check").fetchone(),("ok",))
        self.assertEqual(self.add(cert("1.2.840.10045.2.1"),"other"),0)

    def test_actual_index_renders_fr_and_en(self):
        from qryptpath.quality_dashboard_03 import render
        self.add(cert("1.2.840.113549.1.1.1"))
        self.idx.add_tls_capture("fleet","a",capture("scope","ecdsa_secp256r1_sha256",1027,
                     "classical-signature-observed"),as_of=STAMP,authorized=True)
        report=self.idx.certificate_decisions(FINGERPRINT,as_of=STAMP)
        fr,en=(render(report,language=lang) for lang in ("fr","en"))
        self.assertIn('lang="fr"',fr)
        self.assertIn('lang="en"',en)
        self.assertIn(FINGERPRINT,fr)
        self.assertIn(FINGERPRINT,en)
        self.assertNotEqual(fr,en)
