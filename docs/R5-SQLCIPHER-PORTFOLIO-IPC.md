# R5.50 — Isolated portfolio RPC candidate

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: 33aa5f61774738a181788ff693dac9dd315ed1fc (qualified R5.49).
A dedicated service owns the SQLCipher portfolio and MutationAnchor. It exposes
only login, logout, read and put through a bounded canonical Unix socket protocol.
Kernel peer credentials must match the configured UID; the client also checks
the service UID. Existing portfolio credential, session, tenant and revision
checks remain mandatory. Unknown operations and fields are denied before audit.
No key, path, raw database, administration, generic mutation or restore RPC.
The existing R5.49 gate protects all dispatched audited transactions.

The service, its keys, and both databases must have protected, service-owned
directories and trusted ancestors. The nine tests use a root test orchestrator
and separate unprivileged exec clients; production should use a dedicated
non-root service account. The test key file is synthetic, not a key-custody
implementation. A response lost or too large after commit can leave an
uncertain outcome; never retry automatically. No request deduplication,
service supervision, network transport, global qualification or production
activation. The fixed 4096-byte frame is an experimental bound, not the
full portfolio size limit. Restore/backup key isolation and protection against
replay of the entire anchor remain separate tasks.
