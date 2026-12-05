# R8.8 — Consolidated Alpha 16 experimental qualification

Maher Daoud-Brikci — MIT — 2026-12-05.
Exact qualified candidate 3284b61d4ee18dec9a6f9b5519883c06fa410cf1.
[Campaign](https://github.com/mmxb88/QryptPath/actions/runs/47584515562).
Seven jobs successful: 1533 scheduled executions, 1519 passed,
14 explicitly expected skips, zero failures/errors. Profile and
platform executions, not unique tests; do not add repeats to the
previous 80 Alpha 16 profile checks.

| Profile | Passed | Expected skips | Job |
|---|---:|---:|---:|
| Historical baseline | 496 | 14 | 145876321334 |
| SQLCipher | 83 | 0 | 145876321334 |
| Separate UID | 52 | 0 | 145876321334 |
| Portable Ubuntu | 227 | 0 | 145876321068 |
| Portable Windows Server 2025 | 227 | 0 | 145876321288 |
| Portable macOS ARM64 | 227 | 0 | 145876321330 |
| POSIX Ubuntu | 32 | 0 | 145876321389 |
| POSIX macOS | 32 | 0 | 145876321256 |
| Original PQ encrypted integration | 6 | 0 | 145876321279 |
| Combined TPM CRL encrypted integration | 9 | 0 | 145876321279 |
| Native protected NV combined integration | 10 | 0 | 145876321279 |
| PQ authority transport | 16 | 0 | 145876321279 |
| Mandatory CRL | 9 | 0 | 145876321279 |
| CRL rollback | 9 | 0 | 145876321279 |
| Simulated TPM authority | 7 | 0 | 145876321279 |
| Simulated TPM CRL integration | 7 | 0 | 145876321279 |
| TPM read-only discovery | 8 | 0 | 145876321279 |
| EK evidence | 12 | 0 | 145876321279 |
| Credential activation | 10 | 0 | 145876321279 |
| PCR quote | 12 | 0 | 145876321279 |
| Protected NV | 11 | 0 | 145876321279 |
| Native NV and paired benchmark | 17 | 0 | 145876321279 |

The 14 expected skips are the same five PDF and nine opt-in PQ
tests as Alpha 15. Historical core is unchanged. Portable 37-module
inventory SHA256 identical across all three platforms:
22f6d37a75ea7ec3df52fb95cc6c81eca3257786198d383d2724ea85d1186599.
POSIX inventory identical across both platforms:
d4567e7c68fdb48ec0d7bd6616167476c9f10f22977878c8b6733332029c44dc.

All four native artifacts reproduced their earlier SHA256:
- libqp_transport.so: 6ea813ee7ef54ad1d1b5cb2a4857c5317681671c91ca7ea78b22a51b14d63ac2
- libqp_crl_transport.so: 15dab839ee92e9e69e6bce9eb61bcaf0b87e2f1b611e6ff9fcb4f81b09f7a441
- libqp_pinned_crl_transport.so: 36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9
- qp-native-nv: 490f30247f08ae1bc154714802ce2500f3de40df1075b3ee66affa5529374045

Native encrypted integration: byte-identical restoration, eight
external transitions; interrupted CRL rotation, revocation, replay
and unavailable TPM cases denied mutation, zero external transitions.
Second paired performance campaign (32 samples per operation per
adapter): read median 10.9534725 -> 2.110045 ms; CAS median
37.0757865 -> 6.54893 ms. P95 read 12.034477 -> 2.192551 ms,
CAS 38.127009 -> 6.702674 ms. This corroborates R8.6b on a
different runner, not physical hardware performance.

Limits: native profiles Linux simulator only; no physical TPM,
trusted manufacturer or measured boot provenance, complete state
rollback resistance, real power loss, live relay resistance, or
independent audit/MSP endorsement. Quote and NV profiles separate.
Native NV anchors CRL registry, not each application transaction.
The earlier full-state rollback negative control admitted stale
state. No runtime authorization or production use.
Packaging and publication gates remain separate.
