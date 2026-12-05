# R7.2c — Independent ML-DSA-65 PKI qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Candidate 3f2b641e7b477abf2cba4f84450a567976da313a.
[Independent workflow](https://github.com/mmxb88/QryptPath/actions/runs/47560243209),
job 145799598600, success. Fedora 44 x86_64, OpenSSL 3.5.9,
OpenJDK 25.0.5.1 Red Hat build 25.0.5.1+2.
10/10 tests passed in 1.272 seconds, no failures or skips.

OpenSSL issued a synthetic ML-DSA-65 root/intermediate/server chain.
Both OpenSSL strict X.509 verification and SUN PKIX accepted the
valid chain and rejected unknown trust anchor, missing intermediate,
wrong identity and corrupted leaf signature. Java uses explicit SUN
certificate factory, PKIX validator, signature provider and ML-DSA-65
key factory. Its exact DNS SAN comparison is a lab-specific additional
check, not JSSE hostname validation. OpenSSL used -x509_strict,
-check_ss_sig, -purpose sslserver, -verify_hostname and explicit CA
file, with other CA paths/stores disabled. Revocation was deliberately
disabled in Java for the synthetic offline fixture.

Observed public DER certificate SHA-256:
- root: e18d97a3fd9a1dee3c6b0fc91e6058be240fc34848a1b2e69c3e623658efbb49
- intermediate: 8363c16d51cd7afebdf09a382883a1415ab98932ee45623d5b97457057355e39
- leaf: 64e7cc60daeff739738b18dbda5eb85c85ea6377648f37bd21dea639f4012343
- other: 03f9ab535bf4af442517f68351d979b7928c990b3813e7e81a458c1c2a55d3a2
- corrupted leaf: 3e058c8b8afa0546e160ecf8594b69d69e59c383f3613614d93d9ae8fa466522

The ephemeral certificate bytes were not retained as replayable fixtures.
The logged hashes record the original observations only.

This extends [R7.2b](ALPHA15-INDEPENDENT-MLDSA-VALIDATION.md)
bidirectional signature evidence. It does not qualify Java certificate
issuance, revocation, JSSE TLS authentication, independent hybrid TLS,
production PKI or NIST certification. No real data, network connection
during tests or deployment. The GnuTLS admission blocker remains open.
