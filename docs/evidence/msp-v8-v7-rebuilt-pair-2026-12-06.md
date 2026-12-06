# Rebuilt V8 client / V7 SQLCipher server native integration — 2026-12-06

Verdict: PASS for newly rebuilt executables in the existing hosted synthetic SCM lab.

- Run: https://github.com/mmxb88/QryptPath/actions/runs/47631261239
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47631261239/job/146024096026
- Workflow commit: 4084d62c08a678629adc41956fc685b1f1d35ba7
- Client source: 3bb423ea5712e9b775a6308719d8d628cbbf8d29; CPython 3.15.2 AMD64, OpenSSL 3.5.9.
- Server source: ceb4df085d28572859039fb3003364a175bd8a97; CPython 3.14.10 AMD64, hash-pinned SQLCipher dependency.
- All eleven recorded job steps succeeded. Exact source checkouts verified.
- Per-file SHA-256 and sizes retrieved from job log and preserved in [manifest](msp-v8-v7-rebuilt-pair-manifest-2026-12-06.json), commit 19ded4433eafaa5fac5a1b42480c66cb152c3d80.
- Client 73 files, 31,117,788 bytes; server 92 files, 29,191,559 bytes.

## Verified log markers

```
FROZEN_TLS_ACCEPTED classical=true hybrid=true application_payload_bytes=0 assurance=unknown
SCM_RPC_DESKTOP_OK frozen=true native_tk=true live_rpc=true scoped_inventory=true logout_revoked=true dashboard=true history=true comparison=true export=true csv_import=true json_import=true revision=4
SCM_RPC_ADMIN-DESKTOP_OK frozen=true native_tk=true tenant_created=true user_created=true scope_refused=true revoked_session=true
SCM_CERT_REAL_OK count=554 stable=true no_rpc=true fingerprints_not_logged=true
SCM_RPC_DISCOVERY_OK frozen=true native_tk=true real_store_read_only=true synthetic_draft=true base_preserved=true revision=5 no_real_fingerprints_saved=true
SCM_DISCOVERY_RESTART_OK revision=5 synthetic_asset_persisted=true
SCM_RPC_ADMIN-RESTART_OK persisted_tenant=true persisted_revocation=true
SCM_RPC_STOP_OK frozen_server=true audit_events=118 denied=12 unresolved=0 alpha=5 beta=1 gamma=1
SCM_UNINSTALL_PRESERVED_DATA files=6
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
SCM_RPC_ACCEPTED cycles=3 operations=59 audit_events=118 denied=12 unresolved=0 removed=true
```

The client TLS negotiation and existing SCM scenarios were demonstrated in the same job on the rebuilt pair. They do not establish a TLS discovery-to-save workflow, nor TLS transport of local named-pipe RPC. The certificate-store read was real and read-only; persisted inventory was synthetic. This run did not upload or retain rebuilt binaries, only their manifests and logs. The original retained ZIPs were not exercised in this integration. Production installation, actual client deployments, crash/power-loss durability, code signing and redistribution rights remain outside this admission. No public release or deployment.
