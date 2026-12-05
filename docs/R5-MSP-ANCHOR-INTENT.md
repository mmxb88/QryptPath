# R5.19 — Pre-authorized exact recovery intent

Founder: Maher Daoud-Brikci. MIT.

Parent 0538cf31e3a1f1f5e393ad725b23b6c7838bb4ea. Local targeted tests: 8/8 in 0.190 s. Full regression: 346 tests in 27.816 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression SHA-256 26ed814e76bfb4f5a1693687979580ae85fba295d28896d1946876db360f9108.

A separate schema-2 intent store persists a purpose-bound HMAC-SHA-256 envelope containing the exact preceding and intended succeeding registry references. The registry transaction verifies the successor before commit. Recovery only accepts the previously authenticated exact successor; the prior or a divergent state remains blocked. Tests use synthetic isolated copies to derive intended references; no production preview or recovery service is provided.

Trust assumptions: independently protected anchor storage and path, exclusive access to registry/snapshot, independently generated high-entropy keys, trusted approver and authorized operations. Intent MAC authenticates possession of a shared key, not an individual signature. The store itself is not sealed against modification or whole-file rollback; intents have no expiry or key lifecycle. Earlier APIs must be inaccessible to untrusted callers. A reservation with no committed successor remains deliberately blocked; no safe cancellation protocol is implemented. The eight new tests simulate pending states, not new process-crash experiments. No production qualification or independent audit. Alpha 12 release unchanged.
