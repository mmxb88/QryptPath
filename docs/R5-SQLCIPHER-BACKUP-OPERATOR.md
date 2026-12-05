# R5.51 — Isolated backup operator candidate

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: 5a0cada3f094d8b3e4543761afb033d605f92587 (qualified R5.50).
The service-owned backup endpoint admits only a separate, configured OS
operator UID. The normal portfolio UID cannot invoke it. Three fixed
operations (stage, finish, restore) expose no caller-controlled paths, keys,
checkpoints, backup names or activation. The service derives the current
checkpoint from the authenticated SQLCipher portfolio, verifies it against
the mutation anchor, and holds that anchor guard during the operation.
The existing encrypted backup policy, key revocation, HMAC receipts,
AEAD envelope, and non-overwriting restore remain mandatory. Seven distinct
cryptographic service keys and seven distinct private directories are checked.

The operator receives only an operation status, not ciphertext or secrets.
The offline restored database remains private and inactive. The backup slot
is fixed; rotation, retention and export are not provided. Service-owned
directories and trusted ancestors, exclusive trusted writers using R5.49,
and trusted configuration of the UID-to-role mapping are prerequisites.
Concurrent operations may fail closed; no claim of parallel throughput.
An ambiguous backup-policy reservation is never automatically cleared.
A lost response may leave a committed result; no automatic retry.

Tests use a root laboratory orchestrator and separate unprivileged operator
and portfolio UIDs, not a recommended privileged deployment. This is not
hardware-backed monotonicity, protection against whole-root replay, production
key custody, a hardened service deployment or global qualification.
Nine targeted SQLCipher tests; no prior suites rerun.
