# R9.4c — Signed CRL recovery candidate

Maher Daoud-Brikci — MIT. Alpha 16 release unchanged.

Explicitly stage validated signed CRL bytes in a private directory,
under their SHA-256 digest, before advancing the recoverable witness.
No mutable active-file pointer; the admitted exact witness receipt
selects a stored list. Staging alone grants no admission. The guard
holds the witness lock and SQLite transaction and verifies the
current receipt, exact bytes, signature and CRL freshness.

Offline recovery authenticates the outer journal, requires the
independently recorded predecessor, verifies old and new signed
lists and strictly increasing CRLNumber before witness recovery.
No NV write, automatic retry, replacement of corrupted objects
or fallback to a stale CRL. Missing evidence denies recovery.
An explicitly restaged exact signed missing list can supply the
missing bytes; it does not override the committed digest.

Twelve planned cases: staging without admission, normal rotation,
before/after NV extension, after SQLite commit, missing or tampered
successor, missing active list, invalid signed lists, lower number,
symlink and complete local registry/history replay. Thirty prior
recovery tests retained. Qualification pending.

This is a local registry guard, not an integrated TLS or SQLCipher
application recovery. Exclusive trusted offline operator, private
storage, protected CA and independent keys required; no other writer
between validation and recovery. The candidate does not yet bound
total staged objects or provide garbage collection. Expired successor
blocks recovery; no automatic substitution. No physical TPM, real
power loss, full simulator rollback protection or production admission.
