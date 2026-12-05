# R5.13 — Explicit two-store recovery candidate

Founder: Maher Daoud-Brikci. MIT.

Parent d0efc50557aa6d1879019f42651259c13602b021. Historical local targeted regression: 8 tests OK in 2.684 s. Full regression: 299 tests OK in 25.583 s. Log SHA-256 de20d7a8a596f9ec86bdec1ec726d239f39d72015d2848e312c6fd0f81215f83.

Read-only recovery diagnosis distinguishes aligned and pending-review states. Reconciliation requires the exact independently approved checkpoint and an expected previous witness, verifies ancestry, rejects stale/conflicting references and unapproved descendants, and supports idempotent retry without replaying the portfolio operation.

Three synthetic subprocess exits were tested: after portfolio commit, before witness commit, and after witness commit. Independent approval is simulated by tests; the implementation does not authenticate a human approver. The caller must enforce exclusive ownership of a stable snapshot and independently protected witness. No atomic cross-store transaction, runtime admission, hardware trust anchor, power-loss qualification or production authorization. No change to the existing Alpha 12 release or tag.
