# R9 | detached read-only recovery on Windows

The exact R8 and R9 payloads were verified against their original manifests,
270 and 272 files, and the R5 Setup executable matched its pinned SHA-256.
The copies used for qualification were extracted code slots, not a full
installer-driven upgrade. No installed app or Task Scheduler registration
participated.

The compatibility harness uses two fresh paths with separate file identities.
A native Windows share-mode guard holds read-only handles to the detached
SQLite and DPAPI files. This does not modify ACLs, file attributes, or DPAPI
policy. Exact R8 reads the copy while its real collector and direct read-write
opens are refused. Exact R9 reads the same authenticated starting generation,
then performs a new successful collection on its independent active ledger.
The detached snapshot retains the two prior laboratory TLS observations.
The new generation is a certificate collection, not a new TLS observation.

Only a separate recovery copy may be used. The share guard must remain alive
for the whole recovery session; it is not user privilege isolation, a persistent
rollback lock, or a guard against malicious same-user rewriting. Do not market
this as an automated or write-capable rollback or use it on the active ledger.
No schedule, update, shortcut, public distribution or system change is implied.
