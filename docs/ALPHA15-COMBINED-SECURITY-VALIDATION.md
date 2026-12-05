# R7.6 — Combined encrypted storage and TPM-anchored CRL transport

Maher Daoud-Brikci — MIT — 2026-12-05.

Exact qualified candidate 38ccb76be51835d8f1336fd0af02df62a9fb069c.
[Successful campaign](https://github.com/mmxb88/QryptPath/actions/runs/47575595024),
job 145848050907: 9/9 in 9.213 seconds, no failures or skips.
Fedora 44, CPython 3.12.16, OpenSSL 3.5.9, GCC 16.2.1,
SWTPM 0.10.2, tpm2-tools 5.7, TSS2 4.1.7,
SQLCipher 4.20.0 community (sqlcipher3 0.6.5, hash-checked wheel),
cryptography 46.0.4, cffi 2.1.1, pycparser 3.12.
Read-only container, network none, no new privileges, explicit
CHOWN/SETUID/SETGID/DAC_OVERRIDE/FOWNER/KILL capabilities for the
test orchestrator. No physical TPM device nodes.

Historical qryptpath engine tree checked unchanged against R7.3a.
Embedded native sources compared byte for byte.
Native library SHA-256 unchanged from R7.4b and R7.5b:
36d1f40cd24354038c7cdcc723c88edd17f3087911e0b5968293ab0602a815d9.

The test reuses the four-UID encrypted service/operator/witness/
external authority architecture from R7.3c and replaces its external
transport with the mandatory TPMCRLRegistry-backed PQ adapter from
R7.5b. Separate simulator and CRL registry fixtures under the
authority and external authority UIDs are provisioned explicitly.
The complete encrypted mutate/stage/finish/restore path exercises
the actual external authority RPC, strict mutual TLS admission,
signed CRL verification and pinned snapshots, and simulator NV
commitment checks. Restore output is byte-identical to the source
encrypted database. Runtime activation remains denied.

Observed exact external sequence in each case:
- unavailable authority: 0, checkpoint unchanged;
- simulated loss after acknowledged witness CAS: 1, reopen denied;
- pending replay: 1, reopen denied;
- portfolio/root replay: 2, reopen denied;
- revoked backup-key policy replay: 6, reopen denied;
- complete roundtrip: 8 (portfolio 2, policy 6), restored true;
- TLS CRL registry/history/list replay: 0, checkpoint unchanged;
- TLS client certificate revoked: 0, checkpoint unchanged;
- external simulator unavailable: 0, checkpoint unchanged.

Six prior scenarios were repeated with the stronger combined profile,
and three additional failure scenarios were exercised. Nine successful
profile-specific test executions, not nine globally unique algorithms.
No full-system benchmark or independent security audit. The TPM
simulators anchor CRL registry state, not every application CAS.
No physical TPM protection or resistance to complete simulator-state
rollback (the R7.5b negative control remains applicable). No production
activation. The combined candidate is not a release or a merge to main.
