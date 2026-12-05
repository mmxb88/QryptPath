# R5.14 — Authenticated recovery approvals

Founder: Maher Daoud-Brikci. MIT.

Parent 1fdb348fe879704690e74d20cf8d77a16df76652. Local targeted tests: 8/8 in 0.235 s. Full local regression: 307 tests in 33.461 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression SHA-256 49951ff5820dc84d6552cf92e4c43ecf690ce912ddbc6c0483147d36db8b63e5.

HMAC-SHA-256 with separate 32-byte approval and state keys authenticates the purpose, exact previous and approved checkpoints, issue and expiry time. Maximum lifetime 300 seconds. Strict advancement and transactional compare-and-swap consume approval; repeated and concurrent attempts cannot advance the same witness twice. Expiry checked before and after snapshot inspection, not a guarantee of commit completion before expiry. Tests cover tampering, wrong/reused key, future/expired approvals, expiry during inspection, changed snapshot, invalid scope, replay after reopening, and 32 concurrent attempts.

Trust assumptions: stable exclusively controlled snapshots, protected witness and separate keys, trusted clock, and independent approver review. Symmetric authentication proves possession of the shared key, not individual identity or nonrepudiation. Witness rollback/cloning, clock rollback, malicious trusted caller and direct legacy API access are not prevented. No mandatory runtime gate, revocation or key management, production approval, or independent audit. No change to Alpha 12 release. Next: isolated admission and key lifecycle.
