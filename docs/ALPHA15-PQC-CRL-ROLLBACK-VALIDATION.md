# R7.4b — Persistent signed CRL rollback guard

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate e2db298b550b319607477ce81c8ee5751afc5405.
[Successful campaign](https://github.com/mmxb88/QryptPath/actions/runs/47568662049),
job 145826188286: 9/9 in 0.165 seconds; no failures or skips.
Fedora 44, CPython 3.14.10, OpenSSL 3.5.9, GCC 16.2.1,
cryptography 50.0.0. Read-only container, network none, all
capabilities dropped, no new privileges. Historical engine tree
unchanged and native source bytes compared before execution.

Observed SHA-256:
- native_pinned_crl_transport.c: 602168d22a2aa733ef98deabafe9ee073f9355e80b680f8d56a5e81ecaf43549
- strict_profile.h: 5eafe3d66378dfe7b72f914e13d59283965079e06f25b687bab5ce8733d56a54
- libqp_pinned_crl_transport.so: 36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9

The opt-in registry reuses the authenticated WitnessStore with a
dedicated scope bound to exact CA file bytes. Offline rotation verifies
the previous admitted CRL digest, signatures and a strictly increasing
signed CRL number, and commits the successor digest via exact CAS.
The number is obtained from the signed CRL, not a standalone counter
stored in the registry. TLS admission holds the registry transaction
through one RPC and passes the exact checked byte snapshot into native
code, which verifies its SHA-256 before parsing and loading it.
Direct-root complete CRLs only; new lists and admitted lists must be
currently valid. No automatic adoption, reset or fallback.

Qualified cases: initial read/CAS; revoked-client old-list replay
after reopening the durable registry; revoked-server old-list replay;
signed same-number conflict; lower signed number; unapproved higher
number; tampered/malformed/expired/future rotation; missing registry;
replacement of the CRL path after reading the snapshot. Refused
authority mutations in the relevant RPC tests check no dispatch and
unchanged authority database bytes and receipt. The snapshot test
allows the already admitted snapshot and rejects the changed file
on the next connection. Registry reopen is not a host reboot test.

Trust boundary: operator, CA, trusted clock, registry key and
configuration must be protected. The registry itself remains
rollbackable. Simultaneous replay of registry and CRL, hardware
permanence, independent physical hosts, intermediate CA bundles,
live connection revocation, comprehensive concurrent rotation tests,
and integration with the encrypted backup workflow are not qualified.
The registry scope is based on the CA file; distinct role registries
are required. Nine new profile-specific test executions, not nine
globally unique algorithms. No production activation.
