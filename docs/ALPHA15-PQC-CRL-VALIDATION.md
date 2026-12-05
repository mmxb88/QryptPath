# R7.4 — Mandatory post-quantum certificate revocation

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate c43b101b9edfbb8be005f2264eb05e3b7575b558.
[Successful campaign](https://github.com/mmxb88/QryptPath/actions/runs/47566474515),
job 145819254899: 9/9 in 0.200 seconds, no failures or skips.
Initial campaign 47566351979 had nine successful CRL cases but failed
overall because unittest discovered sixteen imported legacy test cases
whose native library was absent. Corrected runner explicitly loads only
the nine CRL cases and checks the inventory.

Fedora 44, CPython 3.14.10, OpenSSL 3.5.9, GCC 16.2.1,
cryptography 50.0.0. Read-only container, no external network,
all capabilities dropped, no new privileges. Historical engine tree
checked unchanged and embedded native sources compared byte for byte.

Observed SHA-256:
- native_crl_transport.c: 9285643630691c91e7adcca8fe6223313b7ffc0e0111bfe68df6b0d567757353
- strict_profile.h: 5eafe3d66378dfe7b72f914e13d59283965079e06f25b687bab5ce8733d56a54
- libqp_crl_transport.so: 15dab839ee92e9e69e6bce9eb61bcaf0b87e2f1b611e6ff9fcb4f81b09f7a441

The same native library digest was observed in both campaigns.
The separate CRL transport ABI requires a locally configured CRL on
each fresh connection, valid lastUpdate and nextUpdate, ML-DSA-65
signature algorithm, and OpenSSL CRL_CHECK and CRL_CHECK_ALL alongside
the existing strict hybrid mutual TLS admission controls. No fallback.

Nine actual authority cases: valid CRL read/CAS; client revoked after
successful CAS; revoked server; expired CRL; future CRL; altered CRL
signature; malformed CRL; missing client-side CRL; missing server-side
CRL. All eight refusal tests assert no dispatcher entry, identical
database bytes, and unchanged stored receipt. OpenSSL CLI controls
also report certificate revoked (23), expired CRL (12), not yet valid
CRL (11), and CRL signature failure (8, ML-DSA-65 digest_verify).

Scope: synthetic direct-root PKI, same-host loopback, opt-in adapter.
No claim of protected CRL distribution, persistent monotonic CRL
state, trusted clock, rejection of replayed still-valid CRLs,
intermediate-CA CRL bundles, OCSP, mid-connection revocation, complete
encrypted roundtrip with CRL transport, or production activation.
Nine additional profile-specific executions, not nine globally
unique algorithms. The previous native transport remains unchanged.
