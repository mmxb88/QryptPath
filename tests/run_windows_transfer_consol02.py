"""Two-runner native qualification; only the explicitly public synthetic fixture is portable here."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from unittest.mock import patch

from qryptpath.desktop_review_04 import Grant
from qryptpath.desktop_windows_review_05 import WindowsRevocableReview
from qryptpath.offline_observation_register import encode
from qryptpath.quality_cipher_index_04 import wrap_dpapi
from qryptpath.quality_windows_index_05 import WindowsEncryptedQualityIndex, create_windows_private_root
from qryptpath.scan_history_ux04 import SCHEMA, _ALL
from qryptpath.windows_portable_recovery_consol02 import export_portable, restore_portable

TENANT = "product-consol02-fixture"
# Deliberately public synthetic key. Never used with a real customer, account, or backup.
PUBLIC_FIXTURE = sha256(b"QryptPath product-consolidation-02 public two-runner synthetic fixture").digest()
RAW = encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
    dict(sha256="b"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))
EDGE = encode(dict(schema="qryptpath-process-crypto-mappings-1",application="fixture-app",total=1,
                   rows=[dict(library="libssl.so.3",deleted=False)]))
MARKER = encode(dict(schema="qryptpath-public-certificates-1",total=1,rows=[
    dict(sha256="c"*64,public_key_oid="1.2.840.113549.1.1.1",signature_oid="1.2.840.113549.1.1.11")]))


def host_id():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography",
                        0, winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as key:
        machine, kind=winreg.QueryValueEx(key,"MachineGuid")
    if kind!=winreg.REG_SZ or not machine or not os.environ.get("COMPUTERNAME"):
        raise RuntimeError("Windows host identity evidence unavailable")
    return sha256((machine+"\0"+os.environ["COMPUTERNAME"]).encode()).hexdigest()


def wrap(tenant):
    return wrap_dpapi(secrets.token_bytes(32),tenant,authorized=True)


def open_index(root,name,tenant,key,create=True):
    return WindowsEncryptedQualityIndex(root/name,tenant,wrapped_key=key,create=create,authorized=True)


def review(index,tenant):
    grant=Grant(tenant,"admin","cross-runner-synthetic")
    return WindowsRevocableReview(index, lambda:grant),grant


def reject(fn):
    try:
        fn()
    except (OSError,ValueError,PermissionError,RuntimeError):
        return
    raise AssertionError("invalid recovery unexpectedly admitted")


def source(transport):
    transport.mkdir()
    with tempfile.TemporaryDirectory() as folder:
        private=create_windows_private_root(Path(folder)/"Private",authorized=True)
        with open_index(private,"active.qpi",TENANT,wrap(TENANT)) as index:
            backend,grant=review(index,TENANT)
            for raw in (RAW,EDGE):
                index.add_source("fixture","source-host",raw,tenant=TENANT,authorized=True)
            backend.initialize_scan_history(grant,consent=True)
            for n in (3,5):
                backend.save_scan_summary(grant,dict(schema=SCHEMA,coverage=[
                    dict(kind=k,scope=s,status="observed",count=n) for k,s in sorted(_ALL)]),consent=True)
            with patch("qryptpath.windows_portable_recovery_consol02._new_key", return_value=PUBLIC_FIXTURE):
                _, testkey=export_portable(backend,grant,"portable.qpi",consent=True,laboratory=True)
            assert testkey==PUBLIC_FIXTURE
            del testkey
            assert index.counts()["observation"]==2
        sourcefile=private/"portable.qpi"
        raw=sourcefile.read_bytes()
        assert 16 < len(raw) < 16*1024**2 and not raw.startswith(b"SQLite format 3")
        dst=transport/"portable.qpi"
        with dst.open("xb") as stream: stream.write(raw)
        (transport/"manifest.json").write_text(json.dumps({
            "schema":"qryptpath-consol02-public-synthetic-v1","host":host_id(),"build":sys.getwindowsversion().build,"digest":sha256(raw).hexdigest()
        }),encoding="ascii")
    print("CONSOL02_SOURCE synthetic_only=1 windows=1 exported_observations=2 exported_history=2 no_dpapi_blob_transferred=1",flush=True)


def destination(transport):
    assert {p.name for p in transport.iterdir()}=={"manifest.json","portable.qpi"}
    assert (transport/"manifest.json").stat().st_size < 1024
    manifest=json.loads((transport/"manifest.json").read_text(encoding="ascii"))
    assert set(manifest)=={"schema","host","build","digest"}
    assert manifest["schema"]=="qryptpath-consol02-public-synthetic-v1"
    assert re.fullmatch(r"[a-f0-9]{64}",manifest["host"])
    assert type(manifest["build"]) is int and manifest["build"] > 0
    build=sys.getwindowsversion().build
    different_build=manifest["build"]!=build
    different_identity=manifest["host"]!=host_id()
    # Hosted images may clone their Windows MachineGuid and computer name.
    # Require directly observed distinct OS build OR distinct fingerprint.
    assert different_build or different_identity, "distinct Windows environment not established"
    print(f"CONSOL02_ENV source_build={manifest['build']} destination_build={build} "
          f"different_build={int(different_build)} different_iso_identity={int(different_identity)}",flush=True)
    path=transport/"portable.qpi"
    assert 16 < path.stat().st_size < 16*1024**2
    raw=path.read_bytes()
    assert sha256(raw).hexdigest()==manifest["digest"] and not raw.startswith(b"SQLite format 3")
    with tempfile.TemporaryDirectory() as folder:
        private=create_windows_private_root(Path(folder)/"Private",authorized=True)
        with (private/"portable.qpi").open("xb") as stream: stream.write(raw)
        damaged=bytearray(raw); damaged[216]^=1
        with (private/"damaged.qpi").open("xb") as stream: stream.write(damaged)
        with open_index(private,"active.qpi",TENANT,wrap(TENANT)) as index:
            index.add_source("fixture","target-host",MARKER,tenant=TENANT,authorized=True)
            backend,grant=review(index,TENANT)
            kind=lambda a,n,k:restore_portable(backend,grant,a,n,recovery_key=k,consent=True,laboratory=True)
            reject(lambda:kind("portable.qpi","wrong-key.qpi",secrets.token_bytes(32)))
            reject(lambda:kind("damaged.qpi","invalid.qpi",PUBLIC_FIXTURE))
            reject(lambda:kind("portable.qpi","active.qpi",PUBLIC_FIXTURE))
            assert not (private/"wrong-key.qpi").exists() and not (private/"invalid.qpi").exists()
            _,local_key=kind("portable.qpi","recovered.qpi",PUBLIC_FIXTURE)
            assert local_key!=PUBLIC_FIXTURE
            with open_index(private,"recovered.qpi",TENANT,local_key,False) as recovered:
                assert recovered.verify_integrity()
                assert recovered.counts()=={"observation":2,"source":2,"imported":2,"provenance":2}
                assert {r["identity"] for r in recovered.shared_library_name("libssl.so.3")}=={"fixture-app:libssl.so.3"}
                reread,local_grant=review(recovered,TENANT)
                assert len(reread.scan_summary_history(local_grant)["snapshots"])==2
                assert all(recovered.source_bytes(sha256(b).hexdigest(),authorized=True)==b for b in (RAW,EDGE))
            reject(lambda:kind("portable.qpi","recovered.qpi",PUBLIC_FIXTURE))
            assert index.counts()["observation"]==1
            assert index.source_bytes(sha256(MARKER).hexdigest(),authorized=True)==MARKER
        other="product-consol02-other-fixture"
        with open_index(private,"other.qpi",other,wrap(other)) as index:
            backend,grant=review(index,other)
            reject(lambda:restore_portable(backend,grant,"portable.qpi","wrong-tenant.qpi",
                                           recovery_key=PUBLIC_FIXTURE,consent=True,laboratory=True))
            assert not (private/"wrong-tenant.qpi").exists()
    print("CONSOL02_DESTINATION distinct_windows_environment_evidence=1 recovered_observations=2 observations_provenance=2 dependency_fixture=1 history=2 wrong_key=refused wrong_tenant=refused tamper=refused active_preserved=1 original_dpapi_blob=absent",flush=True)


if __name__=="__main__":
    if (os.name!="nt" or os.environ.get("QRYPTPATH_CONSOL02_EPHEMERAL_WINDOWS")!="yes"
            or len(sys.argv)!=3 or sys.argv[1] not in ("source","destination")):
        raise SystemExit("explicit isolated Windows fixture required")
    from test_windows_quality_index05 import set_runner_private_token_owner
    set_runner_private_token_owner()
    (source if sys.argv[1]=="source" else destination)(Path(sys.argv[2]))
