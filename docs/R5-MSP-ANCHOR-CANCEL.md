# R5.20 — Authenticated cancellation before durable dispatch

Founder: Maher Daoud-Brikci. MIT.

Parent a81946766ac1c5ddbd4e35421e35dc074ee33384. Local targeted 8/8 in 0.242 s. Full local regression: 354 tests in 27.301 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression log SHA-256 312ff06266ed5aaa89a038a60f5fa8db744653015d8ce43317e4909eb58ff9d0.

Schema 3 records idle, reserved and dispatched phases. A purpose-separated HMAC authorizes cancellation only while reserved and only if the registry matches the preceding reference. The cancelled envelope MAC is recorded atomically (capacity 1024); replay is rejected. Dispatch is durably recorded before any registry operation. Once dispatched, only exact successor recovery is permitted, even if the old state is visible. Tests simulate these boundaries and a 32-attempt dispatch/cancellation race.

The store must remain independently protected from modification and rollback, with exclusive trusted access to the registry and all older APIs unavailable to untrusted callers. The intent key authenticates shared-key possession, not individual identity. No migration, authenticated store seal, history rotation, new process-crash tests, or resolution of ambiguous dispatched-but-not-committed operations is provided. An identical cancelled intent cannot be reissued. No production authorization, independent audit or complete power-loss qualification. Alpha 12 release unchanged.
