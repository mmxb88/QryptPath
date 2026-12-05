# R5.21 — Authenticated intent store

Founder: Maher Daoud-Brikci. MIT.

Parent 96a52acd9cc2e1ebc680bca4e4b1033a5b9afea4. Local targeted tests: 16/16 in 0.475 s (8 R5.20 and 8 new tests). Full local regression: 362 tests in 27.340 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression log SHA-256 49898276f8d7c5eacc19092eb5d3f24c3f19299f5fe88866b7b17bc7024b1624.

Schema 4 authenticates the SQLite schema, reference, pending intent, intent key fingerprint, lifecycle and cancellation history using a dedicated 32-byte HMAC-SHA-256 key. Verification and resealing occur inside the same transaction. Tests cover direct reference substitution, phase downgrade, pending erasure, cancellation history deletion, schema alteration, key mismatch and intact-schema legacy rejection, injected reseal failure and a concurrent dispatch/cancellation race.

The anchor key and all other secrets must be independently generated and protected. Key separation checks cover supplied keys but do not establish global provisioning. The store does not detect whole-file rollback or clones; old APIs must be inaccessible even if an attacker modifies the schema version. No migration, power-loss qualification, recovery of ambiguous dispatched operations, production runtime admission or independent audit. Alpha 12 release unchanged. No new hosted CI run for this candidate.
