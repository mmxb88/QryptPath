# Frozen TLS observation to SQLCipher persistence — 2026-12-06

Verdict: PASS for the rebuilt pair in the hosted synthetic Windows SCM laboratory.

- Failed attempt 47632425666: fixture passed a dict instead of encoded JSON bytes to certificate review. Previous 118 audit events were reached; the TLS save did not occur.
- Fix: fbbec5dc73883f11d403f8cad9cd5f7dddacbd56.
- Successful workflow: f9e01e4ecea75d41d79645e6c2e70342257fd42f.
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47632882112
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47632882112/job/146029229588
- All twelve recorded steps completed successfully.
- Client source fbbec5dc73883f11d403f8cad9cd5f7dddacbd56, Python 3.15.2 AMD64, OpenSSL 3.5.9.
- Server source ceb4df085d28572859039fb3003364a175bd8a97, Python 3.14.10 AMD64 and hash-pinned SQLCipher.
- Per-file SHA-256 manifest: [165 files](msp-v8-tls-persistence-manifest-2026-12-06.json), commit 42225733f2cab5c53335d87b746f501578e02e49.

## Retrieved log evidence

```
TLS_FIXTURE_PREFLIGHT_OK base_assets=2 draft_assets=3 revision=5
FROZEN_TLS_ACCEPTED classical=true hybrid=true application_payload_bytes=0 assurance=unknown
SCM_RPC_STOP_OK frozen_server=true audit_events=118 denied=12 unresolved=0 alpha=5 beta=1 gamma=1
SCM_RPC_TLS-SAVE_OK revision=6 evidence=tls-a5db57470c14bd18190bcb3c911cf1fa64642acaa732bbb42b30ca0ae3b0b319-kex source_sha256=53587f176af7956512d22119f466b5691519f400f2b30296b49b6273b3f51c8c hybrid=true application_payload_bytes=0 manual_review=true
SCM_RPC_STOP_OK frozen_server=true audit_events=130 denied=12 unresolved=0 alpha=6 beta=1 gamma=1
SCM_RPC_TLS-RESTART_OK revision=6 evidence=tls-a5db57470c14bd18190bcb3c911cf1fa64642acaa732bbb42b30ca0ae3b0b319-kex source_sha256=53587f176af7956512d22119f466b5691519f400f2b30296b49b6273b3f51c8c
SCM_RPC_STOP_OK frozen_server=true audit_events=138 denied=12 unresolved=0 alpha=6 beta=1 gamma=1
SCM_UNINSTALL_PRESERVED_DATA files=6
LAB_SERVICE_LOGON_RIGHT_REVOKE_OK
SCM_TLS_PERSISTENCE_ACCEPTED cycles=5 operations=69 audit_events=138 denied=12 unresolved=0 removed=true
```

Real loopback hybrid TLS handshake and real local RPC/SQLCipher persistence were exercised. GUI confirmations and the test CA injection were controlled by the laboratory. The inventory records a SHA-256 reference, not the full TLS observation or a signed attestation. The hybrid group remains unknown-review-required; no migration authorization or complete PQ assurance. The local named-pipe RPC is not claimed to use TLS. Existing real Windows certificate read remained read-only; only synthetic inventory persisted.

Client 73 files, 31,125,352 bytes; server 92 files, 29,191,559 bytes. Newly rebuilt binaries were not retained as downloadable artifacts, and original ZIPs are not covered by this run. No permanent installer, code signing, power-loss durability, production deployment or redistribution clearance established. Next: standalone installation candidate with strict synthetic gates and retained exact binaries, subject to redistribution review. No new workflow requested by this evidence commit.
