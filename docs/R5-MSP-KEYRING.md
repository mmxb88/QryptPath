# R5.15 — Approval key lifecycle candidate

Founder: Maher Daoud-Brikci. MIT.

Parent 6e7583762acda3bc33f0b57bcf5ee47393248de9. Local targeted tests: 8/8 in 0.221 s. Full regression: 315 tests in 25.202 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression log SHA-256 de43d1d9b524d89f84a08e2fd07545fded007e7c74ea2529455debf4566862e7.

A new version-2 witness schema maintains distinct state, administrator and approval key fingerprints. Approval-key rotation/revocation, generation compare-and-swap, bounded non-reuse history (1024 keys), and authenticated checkpoint consumption share the same SQLite write transaction. Older witness API rejects schema 2. Tests exercise reopening, role separation, stale generations, refusal of retired keys, absence of raw keys from registry rows, HMAC and expiry rejection, concurrent rotation and concurrent revocation versus application. A successful approval committed before revocation is not retroactively undone.

Trust assumptions: independently protected witness database, stable exclusive snapshot, independently generated high-entropy 32-byte keys, trusted clock, trusted administrator and authorized approver. Registry contents are not independently authenticated; direct DB modification, rollback or cloning may bypass these controls. No migration from a v1 witness, administrator/state key rotation, durable external key custody, individual identity or hardware-backed trust, runtime admission or production certification. No claim of complete anti-rollback protection. Alpha 12 release is unchanged.
