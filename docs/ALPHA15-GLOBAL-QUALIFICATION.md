# R7.7 — Consolidated Alpha 15 experimental qualification

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact candidate 23a1149940742b73cfe04f8caf4cf789f020a7fa.
[Campaign](https://github.com/mmxb88/QryptPath/actions/runs/47575813602).
All seven jobs completed successfully. 1453 scheduled test executions,
1439 passed, 14 explicitly expected skips, zero failures or errors.
Counts are executions across profiles and platforms, not unique tests.

| Profile | Passed | Expected skips | Job |
|---|---:|---:|---:|
| Historical baseline | 496 | 14 | 145848749149 |
| SQLCipher | 83 | 0 | 145848749149 |
| Separate UID | 52 | 0 | 145848749149 |
| Portable Ubuntu | 227 | 0 | 145848749061 |
| Portable Windows Server 2025 | 227 | 0 | 145848749047 |
| Portable macOS ARM64 | 227 | 0 | 145848749263 |
| POSIX Ubuntu | 32 | 0 | 145848749181 |
| POSIX macOS | 32 | 0 | 145848749144 |
| Original PQ encrypted integration | 6 | 0 | 145848748856 |
| Combined TPM CRL encrypted integration | 9 | 0 | 145848748856 |
| PQ authority transport | 16 | 0 | 145848748856 |
| Mandatory CRL | 9 | 0 | 145848748856 |
| CRL rollback | 9 | 0 | 145848748856 |
| Simulated TPM authority | 7 | 0 | 145848748856 |
| Simulated TPM CRL integration | 7 | 0 | 145848748856 |

Historical expected skips: five PDF tests and nine opt-in PQ
laboratory tests. These are not failures; the corresponding prior
Alpha 14 evidence remains separate. Historical test suite times:
15.488 s baseline, 1.732 s SQLCipher, 6.555 s separate UID.
Portable 37-module inventory SHA-256 identical across all three
platforms: 22f6d37a75ea7ec3df52fb95cc6c81eca3257786198d383d2724ea85d1186599.
POSIX inventory identical across both platforms:
d4567e7c68fdb48ec0d7bd6616167476c9f10f22977878c8b6733332029c44dc.

Experimental Fedora 44 / Python 3.12.16 / OpenSSL 3.5.9 /
SQLCipher 4.20.0 / SWTPM 0.10.2. Native binaries reproduced
their previously recorded SHA-256 digests:
- libqp_transport.so: 6ea813ee7ef54ad1d1b5cb2a4857c5317681671c91ca7ea78b22a51b14d63ac2
- libqp_crl_transport.so: 15dab839ee92e9e69e6bce9eb61bcaf0b87e2f1b611e6ff9fcb4f81b09f7a441
- libqp_pinned_crl_transport.so: 36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9

Experimental profile timings in table order: 3.082, 10.293,
0.332, 0.161, 0.176, 0.621, 1.304 seconds. Both encrypted
roundtrips recorded eight exact external transitions and byte-identical
restore output. Combined TLS revocation, CRL/registry/history replay
and simulator-unavailable cases recorded zero transitions and unchanged
portfolio checkpoint. The full simulator-state rollback negative
control again admitted the stale credential, confirming the limitation.

The portable results do not qualify native PQ/SQLCipher/TPM on
Windows or macOS. Independent Java cryptographic interoperability,
native Windows metadata collection and earlier PDF/PQ opt-in profiles
retain separate evidence; they were not rerun in this campaign.
No physical TPM, production deployment or independent security audit.
This document qualifies the exact candidate, not a future release
commit. Packaging, metadata, provenance and release gates remain
separate. Do not add these repeat executions to the prior cumulative
874 profile-check count.
