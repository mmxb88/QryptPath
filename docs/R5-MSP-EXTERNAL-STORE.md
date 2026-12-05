# R5.23 — Persistent external trust-root prototype

Founder: Maher Daoud-Brikci. MIT.

Parent 2fbee054fd18daaca9390bc1a5760f9ed931c5c4. Local targeted tests: 8/8 in 2.705 s. Targeted log SHA-256 c3a6e5cd46c0eab5cc64e0f8c950b18e1834ceb67f0bd1bc5d6713600189de40. Full regression attempt timed out at the runner limit; 377-test qualification is NOT established.

Local SQLite implementation of the R5.22 CAS contract with FULL synchronous transactions, explicit identity and client key fingerprint, separate HMAC service key, persistent random claim, exact generation comparison and stale claim rejection. Tests cover identity/key mismatch, tampered reservation, 32 competing claims, integration and three process exits (after claim, before finish commit and after finish commit).

This is a trusted-process prototype, not an authenticated remote service. Both keys are available to its caller; no OS/process isolation, transport authentication, remote deployment, external anti-rollback hardware or protection against whole-service database restoration. An authorized claimant can supply a new MAC; the service does not independently validate registry semantics. Pending claims deliberately have no automatic recovery. Process exits do not establish power-loss durability. No production qualification. Alpha 12 unchanged.
