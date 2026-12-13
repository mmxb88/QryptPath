# Product consolidation 01 — continuity boundary

Baseline: [review commit 63fb04fd](https://github.com/mmxb88/QryptPath/tree/63fb04fd03361975d74ba11e33305f7305955ab4). This assessment changes no recovery engine, key format, live data, or policy. It does not distribute RC02 or affect the relay.

| Requirement | What exists | What remains unqualified |
| --- | --- | --- |
| Source-identical encrypted recovery copy | The Windows recovery module builds a new SQLCipher copy in an owner-only NTFS location, verifies encrypted header, integrity, database version, tables/counts and history, then publishes without replacing an existing filename. Existing Windows UX05 round-trip independently checked exact synthetic source bytes. | Not an active-index replacement. Qualification applies to tested source revisions and fixtures, not every device or release. |
| Restore on another host independent of original account | **No demonstrated product path.** The index and its backup key input use user-scoped DPAPI plus tenant binding. [Microsoft documents](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) that the originating credentials and generally the same computer are required. Portable encrypted .qpr code exists for a bounded observation-register envelope; it is not a full live SQLCipher index, key escrow, or Windows scan-history recovery. | Require explicitly owned, approved portable recovery-key custody and recovery-set authentication before implementation; no change to DPAPI scope, extraction of host credentials, or automatic export. A two-host test must succeed without the original DPAPI wrapper on host B and refuse erroneous key/tenant before publication. |
| Genuine interrupted publisher | Prior UX05 covered an injected Python exception. Added a native test that launches the old recovery engine in a separate child, reaches the verified staged-before-rename boundary and uses actual Windows process termination. It checks encrypted orphan remains private, destination is absent, the source and history are intact, and only a fresh explicit retry publishes. No hooks in production code. | Linux imports/collects the test but skips native execution. A real process exit is distinct from a system crash, post-rename interruption, disk-full/fsync faults or power loss. An orphan is not promoted and the product does not auto-clean it. |
| Key rotation | A separately keyed encrypted copy is supported and was tested under one identity; this is not rotation of the active key or revocation of the old copy. [SQLCipher documents](https://www.zetetic.net/sqlcipher/sqlcipher-api/) both export and rekey primitives; their presence does not establish product rotation. | Verify a new destination with new key before any authorized activation; prove old key fails on the new copy, old key opens only explicitly retained old copy, and crashes cannot select the wrong active/index/key generation. Retention and secret disposal require approval. |
| Migration | A bounded SQLCipher schema migration exists, and the recovery flow gates database user versions (1/2) and preserves source version in the new copy. | Qualify coordinated Windows app/data/runtime migration separately using fixed exact-version fixtures, interrupted transactions, negative/downgrade cases and retained authenticated backups; no implicit upgrade in recovery. |
| Anti-rollback | DPAPI/context, SQLCipher integrity and bounded schema versions check identity and content validity. Recovery deliberately permits historic backups into a new path and does not switch the active file. | There is no independent monotonic authority. Restoring all locally held state cannot be claimed detectable. Future authorization needs a separate authority or expressly accepted limited threat model; verify old, stale, replayed, poisoned and absent state, with no silent fallback. |

## Running the native test

On a dedicated, approved disposable Windows NTFS runner with the same qualified pinned SQLCipher binary as UX05:

```powershell
$env:QRYPTPATH_CONSOL01_EPHEMERAL_WINDOWS='yes'
python -m unittest discover -s tests -p test_backup_continuity_consol01.py -v
```

The test uses only synthetic Windows per-test directories, ephemeral DPAPI-wrapped keys on a private process pipe, existing owner-only ACLs and a test-only publication barrier. It cannot expose a release binary, migrate a customer database, publish the staged artifact outside the temporary directory, or modify the usual PC.
