# R5.52 — External exact-state witness candidate

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: afd904e024317d9bd16f9d8d80c923991dc3b3ed (qualified R5.51).
The opt-in witnessed profile binds the entire authenticated root row to an
independent authority, including identity, client, root generation, reference
and exact pending tag. Portfolio and backup-policy scopes are distinct.
Both roots must use the witnessed profile together at the backup endpoint.
Each root read verifies the current authority digest; each root change advances
the authority via an exact durable CAS before local commit, including transitions
to pending at the same root generation. Authority failure, stale root, counter
exhaustion or uncertainty after CAS fails closed. No automatic reconciliation
or re-enrollment; enrollment is a trusted, explicitly fresh bootstrap.
Existing experimental APIs remain available; the witnessed profile is opt-in.

A deployment must provide a durable, independently protected, linearizable,
non-rollbackable authority, authenticated access and exclusive trusted service
ownership. Serving concurrent cloned roots is not qualified. This change does
not provide a TPM, remote witness, deployment backend, or physical protection
against replay of the witness itself. The test-only SQLite witness is stored
separately and deliberately kept current while service databases are replayed.
Its replay along with the service databases is outside the tested threat model.
No production activation or permanent immunity claim. Ten targeted SQLCipher
tests cover real local database replay, revocation, pending-state replay,
authority failure and explicit profile admission. Prior suites are not rerun.
