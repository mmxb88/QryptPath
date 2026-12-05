# R7.3c — Encrypted portfolio and backup with PQ external authority

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate 4a22bca09f22a669f64bba6588b72517872c00b7.
[Successful run](https://github.com/mmxb88/QryptPath/actions/runs/47565689590),
job 145816820179: 6/6 in 3.494 seconds, no failures or skips.
Initial run 47565463545 stopped during synthetic certificate setup;
the corrected fixture uses actual newline separators and records
OpenSSL errors. The test orchestrator has CAP_KILL to terminate its
different-UID synthetic workers. Read-only container, no external
network, no-new-privileges and the other scoped capabilities retained.
The workflow checks the historical qryptpath tree against the R7.3a
baseline and compares embedded native sources against the checkout.

Fedora 44, CPython 3.12.16, OpenSSL 3.5.9, GCC 16.2.1,
SQLCipher 4.20.0 community (sqlcipher3 0.6.5, hash-checked wheel),
cryptography 46.0.4, cffi 2.1.1, pycparser 3.12.
Native library SHA-256 unchanged from R7.3b:
6ea813ee7ef54ad1d1b5cb2a4857c5317681671c91ca7ea78b22a51b14d63ac2.

The laboratory reuses the R6.2 managed-service and backup-operator
protocol, witnessed roots and R6.3 AnchoredWitnessStore, backed by
the R7.3b strict PQAuthorityAnchor. The local witness and external
authority run under distinct UIDs, with private leaf keys installed
in separate roots, and a fixed loopback endpoint. The managed service
and backup operator are also distinct UIDs in the full roundtrip.
The external authority checks that the witness database is not
accessible to it, and the witness checks the converse. The test
orchestrator remains privileged inside the isolated container.

Observed external sequence, checked as an exact contiguous list:
- unavailable: 0, portfolio checkpoint unchanged;
- simulated loss after acknowledged witness CAS: 1, reopen refused;
- pending replay: 1, reopen refused;
- portfolio and root replay: 2, reopen refused;
- backup-key revocation and policy/root replay: 6, reopen refused;
- complete mutate/stage/finish/restore: 8 (portfolio 2, policy 6),
  restored encrypted file byte-identical to source, reopen succeeded.

The acknowledgment-loss case injects an error after an acknowledged
witness CAS; it is not a packet-loss experiment. Revocation here is
backup-key policy revocation, not TLS certificate revocation.
The four active UIDs are on the same host; this does not establish
physical isolation, hardware anti-rollback, WAN behavior or
protection against replay of every authority simultaneously.
The operator's restore receipt explicitly denies runtime activation.
No production activation, no real customer data. Six additional
profile-specific test executions, not six globally unique algorithms.
