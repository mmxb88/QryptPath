# R9.4d — Recoverable CRL strict PQ TLS integration

Maher Daoud-Brikci — MIT. Alpha 16 release unchanged.

New opt-in client/server transport reuses the existing native
pinned-CRL library loader and channel, strict hybrid mutual TLS,
bounded I/O, certificate pins and unchanged exact-CAS dispatcher.
The recoverable CRL guard selects the exact admitted signed bytes
without a mutable CRL path and holds the witness lock and SQLite
transaction through the RPC. Separate client and server registries,
simulators and keys are mandatory operational prerequisites.
Separate application and server registry database paths are checked.
Pending or inconsistent recovery evidence denies admission.
No recovery operation is exposed via RPC.

Ten planned integration tests: initial exact CAS, interruption before
NV extension (explicit recovery restores previous valid CRL),
interruption after extension for server and client registries,
interruption after SQLite commit, staging without admission, missing
or tampered active list, local registry/history replay after recovery,
and guarded snapshot stability. Revoked credentials must remain
denied after committed recovery. Actual native TLS loopback and
simulated NV, synthetic signed PKI; no external service.
Forty-two retained recovery tests are included. Qualification recorded below.

Scope: no physical TPM, production deployment, privileged host
resistance, full simulator rollback protection, real power loss or
independent audit. Exclusive trusted offline recovery operator
required; do not recover during live requests. This recovers CRL
registry state only, not the application CAS/SQLCipher transaction.
No automatic retry, fallback, remote recovery or provisioning.
Native library and historical engine remain unchanged.

## Qualification result

Exact tested candidate 4902c4b8cacaf814d53b870d4f605e348474cce3.
[Campaign](https://github.com/mmxb88/QryptPath/actions/runs/47587867510),
job 145887077877: success. 42 retained and 10 new tests passed,
no failures/skips. New TLS suite: 1.449 seconds. Native strict
mutual PQ TLS loopback, actual SQLite and two independent SWTPM
registries with synthetic signed ML-DSA CRLs. Explicit recovery
never extends NV, verified unchanged digests. Revoked peers remain
blocked after committed recovery. No application recovery or hardware
qualification. Next gate: separate-UID encrypted roundtrip integration.
