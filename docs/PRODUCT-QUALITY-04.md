# QryptPath — Product Quality 04 / Qualité produit 04

**Laboratory candidate; the current Windows pilot and RC02 are unchanged. / Candidat de laboratoire ; pilote Windows et RC02 inchangés.**
No customer data, no production migration, no publication of a binary, no payments and no changes to the usual PC. Commercial entitlement and end-to-end identity isolation are not admitted.

## Local key and persistence controls

- The new laboratory profile opens only SQLCipher 4. If runtime, directory permissions, key, scope or file type are wrong it refuses; it never falls back to SQLite in cleartext. POSIX filesystem support only for encrypted index operations in this candidate; the separate Windows DPAPI test exercises the established native key wrapper, not NTFS or the installed Desktop.
- The passphrase path reuses QryptPath's existing scrypt parameters, an independently persisted fresh caller-supplied salt, and a tenant-bound domain separation. The Windows key envelope reuses the existing current-user DPAPI primitive with an authenticated tenant-bound payload. It is not a tenant identity provider or machine-wide protection. There is no tested production keystore, key rotation, rollback witness, split-role model, or secure erasure of all Python/OS memory. The review adapter consumes a grant from a trusted session callback; it does not authenticate an actual organization's account.
- Encrypted database and WAL were observed natively. Test fixtures could not find the known plaintext marker on disk; plaintext SQLite and wrong keys were refused. SQLCipher temporary storage is configured in memory and the library memory security option is on. This does not attest swap, crash dumps, malicious same-account actors, or complete OS/filesystem leakage resistance.
- Encrypted backup is stage-and-publish without replacement, independently keyed, reopened and checked for integrity, matching observation/provenance counts, and recovered exact source hash in the native test. Plaintext export is disabled in this profile. Reopening an encrypted backup does not demonstrate recovery from a physical power cut, missing key, or full backup rollover. Encrypted schema v1 → v2 adds a scoped search index transactionally; no automatic conversion of existing plaintext indexes or RC02 data.
- The Linux native recovery job uses separate forced process exits before and after the commit, then verifies data and SQLCipher integrity. Process termination is not a power-off reliability test.

## Desktop and users

The new optional Tk review view binds to SQLCipher and supports exact searches and filters, ordered findings, and navigation from a finding to the exact stored source digest. A changed or unauthorized scope clears the view. The actual GUI was exercised under Linux Xvfb with a real SQLite/SQLCipher database; no such test on the installed Windows Desktop. Company identity integration and end-to-end MSP account separation are still required. There is no user-time claim: the consent-based protocol is in the evidence package.

## Native environments and limitations

Maher's authenticated PC was sampled read-only: Windows and already-running Debian WSL2 had no detected SQLCipher driver/library in the checked contexts, and Windows had only about 549 MiB free at the read. No installation, host change or display test was started. Native tests then ran on standard public GitHub runners, isolated from Maher's PC. No launch schedule or relay changes.

The mixed workload is **synthetic observations** over real database engines, not live enterprise collection. It covers certificate, native PKI record shape, SSH key, process/library mapping, package, TLS standard capture shape, TLS laboratory capture shape and SSH negotiation claim. Record counts, provenance counts, contradictions and cross-links are checked. Wall/CPU, RSS, SQLite/WAL disk, and query timing use identical fixtures with one reader and one writer for a short controlled interval. Report the recorded SQLite and SQLCipher versions, not an encryption-only causal claim: storage engine builds differ. This is not an endurance qualification for 24 hours.

## Reproduction

- [Native Linux SQLCipher and Windows DPAPI run](https://github.com/mmxb88/QryptPath/actions/runs/49162980261); native Tk/evidence link on [Linux CI job](https://github.com/mmxb88/QryptPath/actions/runs/49163101191/job/151236383619). Python package `sqlcipher3==0.6.5`, pinned Linux wheel SHA-256 `fc60aa16b9fe676797cdfcb9988f0b7cc0fda1fe1b2d7fc31a8648c7c786ebf1`; tested engine SQLCipher 4.20.0 community / SQLite 3.54.1. The runtime wheel is not redistributed.
- [Encrypted process recovery](https://github.com/mmxb88/QryptPath/actions/runs/49163271356): both intentional exit codes 79; before COMMIT zero newly visible rows, after COMMIT one visible row with exact source SHA-256 after reopening.
- [Same-runner mixed database comparison](https://github.com/mmxb88/QryptPath/actions/runs/49163194822) and [CBOMkit interchange](https://github.com/mmxb88/QryptPath/actions/runs/49163327412) are independent of the short key/GUI checks. Check actual workflow outcome before inferring a comparison or successful interchange.
- Decision-user baseline: time actual consenting operators completing the same four scoring tasks, counterbalanced with and without QryptPath; do not present technical latency as labor savings.
