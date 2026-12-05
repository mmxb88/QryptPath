# R6.2 — Witnessed SQLCipher integration

Founder: Maher Daoud-Brikci. MIT.
Base: R6.1, 6bff77cc32e99166ee65f3fd24759529d27a25c3.

Explicit offline bootstrap: validate two matched, separately keyed fresh
roots and derive only scope/digest entries. Trusted quiescent provisioning
must establish freshness independently; generation zero alone is not proof.
The authority operator provisions its own database once, under a distinct
UID and key. No root key or portfolio content is transmitted in bootstrap
entries. Reopening both roots requires one exact WitnessClient instance,
matching identity/client and separate root paths and keys. Existing
portfolio and backup transaction rules remain intact.

Six targeted tests use a root laboratory orchestrator, non-root authority
and managed-service processes, and a distinct non-root backup operator
for the full stage/finish/restore path. The managed service is authorized
for both witness scopes; this is not separation of portfolio and policy
into different managed-service processes. The authority database is
inaccessible to the managed service, and both authority and policy DBs
are inaccessible to the operator. Test full encrypted roundtrip, restored
ciphertext equality, exact counters, portfolio and revoked policy replay,
real authority unavailability, simulated lost CAS acknowledgement after
an actual committed IPC advance, and same-generation ready-root replay
after pending reservation.

The bootstrap assumes exclusive trusted writers, private directories
and protected ancestors. Legacy direct APIs must be excluded in deployment.
This candidate does not implement a production daemon supervisor,
hardware-backed counter, independent remote host, automatic reconciliation,
power-loss qualification or a protection against replay of the complete
authority itself. No runtime activation; no customer data.
Qualification pending until actual independent results are recorded.
