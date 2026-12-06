# Alpha 17 — Consolidated experimental qualification

Maher Daoud-Brikci — MIT — 2026-12-05 (Quebec).

Exact qualified candidate: 316c9eaac9b2ba2d75db95ae5d8b775cfe0f2bf8.
[Campaign 47588286809](https://github.com/mmxb88/QryptPath/actions/runs/47588286809):
all eight jobs successful. 1595 passed / 1609 scheduled executions,
14 expected skips, zero failures/errors. Counts include repeated
platform and profile executions, not distinct test cases.

| Profile | Passed | Scheduled | Job |
|---|---:|---:|---|
| Historical baseline, SQLCipher and separate UID | 631 | 645 | 145888396013 |
| Portable Linux | 227 | 227 | 145888396223 |
| Portable Windows | 227 | 227 | 145888396309 |
| Portable macOS ARM64 | 227 | 227 | 145888396186 |
| POSIX Linux | 32 | 32 | 145888396174 |
| POSIX macOS | 32 | 32 | 145888396247 |
| Experimental native laboratory | 207 | 207 | 145888396290 |
| Windows TPM synthetic report | 12 | 12 | 145888396139 |

Historical: 496/510 baseline, 83/83 SQLCipher 4.20.0 community,
52/52 separate UID. Fourteen exclusions match the previously approved
five PDF and nine opt-in PQ cases. Portable inventory SHA256
22f6d37a75ea7ec3df52fb95cc6c81eca3257786198d383d2724ea85d1186599
(37 modules); POSIX inventory SHA256
d4567e7c68fdb48ec0d7bd6616167476c9f10f22977878c8b6733332029c44dc.
Windows PowerShell synthetic tests and separate default no-query
entry-point check pass; no Windows device query.

Experimental suites: 143 Alpha 16 retained executions plus
14 NV recovery, 16 coordinated SQLite witness recovery, 12 signed
CRL recovery, 10 strict PQ TLS recovery and 12 four-UID recoverable
encrypted integration. With Windows 12, the new profile adds 76
executions. Recovered pre-extension encrypted roundtrip completed
eight external transitions (portfolio 2, policy 6), byte-identical
restoration; recovered committed revocation denied mutation with
zero external transitions and no backup output.

Four reproducible native binary SHA256 values:
- libqp_transport.so: 6ea813ee7ef54ad1d1b5cb2a4857c5317681671c91ca7ea78b22a51b14d63ac2
- libqp_crl_transport.so: 15dab839ee92e9e6bce9eb61bcaf0b87e2f1b611e6ff9fcb4f81b09f7a441
- libqp_pinned_crl_transport.so: 36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9
- qp-native-nv: 490f30247f08ae1bc154714802ce2500f3de40df1075b3ee66affa5529374045

Retained paired simulator benchmark (32 samples per operation and
backend): median read 14.4537915 -> 2.7741615 ms, CAS 48.280482 ->
8.6543145 ms. Not recovery latency, hardware or production performance.
The full simulator/local rollback negative control still permits a
stale credential; this limitation is explicit, not a failed test.

Tree comparison against public Alpha 16 af5a001fc7b80c19a18cb3a2ee7fb3b7d31b9740:
432 -> 457 files, 25 additions, no changed or deleted prior blobs.
No physical TPM, actual power loss, malicious host resistance,
trusted manufacturer provenance or independent audit qualified.
Recovery is explicit and limited to NV history, SQLite witness and
CRL registry, not application CAS or SQLCipher interrupted mutations.
Trusted exclusive writer and separately protected keys required.
No production authorization. Portable Windows/macOS tests do not
qualify native PQ, SQLCipher or TPM profiles on these platforms.
