# R5.16 — Authenticated keyring candidate

Founder: Maher Daoud-Brikci. MIT.

Parent fcaefe9d5cf56dd9d32cd4d2fb382e8e32ec1de1. Retained local targeted log: 16 tests OK in 0.382 s (8 existing keyring tests and 8 sealed keyring tests). Retained full regression log: 323 tests OK in 27.687 s. Regression log SHA-256 aaaa705f4143e18a8f215334557324160958d44bb7899006c415c8926e0cafb9.

New schema 3 uses a separate 32-byte HMAC-SHA-256 key to authenticate the SQLite schema, checkpoint, key fingerprints, generation and used-key history. Seal verification and recalculation occur within the same write transaction. Tests cover legitimate lifecycle, active-key substitution, history deletion, checkpoint substitution, schema changes, incorrect key, intact-schema legacy rejection, injected seal failure rollback, and concurrent rotation.

Trust limitations: a protected key and exclusive access to a trusted database path are required. Complete database rollback or cloning can preserve a valid MAC. The legacy schema check is not a defense against adversarial modification of user_version followed by use of an older API. No production runtime admission, independent custody, hardware trust anchor, exhaustive crash qualification or encryption at rest. The keyring schema change has no migration procedure. Alpha 12 release is unchanged.
