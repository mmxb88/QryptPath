# QryptPath 0.1.0 Alpha 13 — Experimental research release candidate

Founder: Maher Daoud-Brikci. Copyright (c) 2026 Maher Daoud-Brikci. MIT.

Proposed tag: v0.1.0-alpha.13. Proposed release title: QryptPath 0.1.0 Alpha 13 — Experimental Security Research. Publish as a pre-release, not latest stable. Source archive only; no package publication, new DOI claim or live deployment.

## Exact qualification

R5.54 qualified commit: fd9ac9c84d0f89bc9075655409c8d31a5736bbd7.
[Independent Linux run 47548025894](https://github.com/mmxb88/QryptPath/actions/runs/47548025894).
598 discovered tests: 584 passed, 14 skipped, zero failures/errors.
Baseline 464/478 (14 skips); SQLCipher 83/83; separate UID and replay 37/37.
Durations 15.928 + 1.016 + 3.522 = 20.466 seconds.
Five optional PDF cases and nine opt-in specialized PQC cases skipped.
SQLCipher 4.20.0 Community; CPython 3.12 Linux. This is not a qualification of Windows/macOS or the excluded cases. The release candidate derives from the qualified commit with release metadata, documentation and Python version constant changes only; it is not an identical commit. Version metadata must be checked before tagging.

## Changes since Alpha 12

- Experimental SQLCipher encrypted portfolio and backup-key policy, AES-256-GCM encrypted snapshots and authenticated publication.
- Offline non-overwriting restore, monotonic checkpoint, audited portfolio mutation reservations.
- Separate-UID local IPC for portfolio users and backup operators; keys remain service-side in the laboratory.
- Exact-state witness interface for portfolio and policy roots, including pending reservations and key revocation.
- Byte-compatible canonical JSON encoding optimization.

R5.53 [paired benchmark](https://github.com/mmxb88/QryptPath/actions/runs/47547793997) compared exact base and candidate checkouts, 900 audited operations in total: median read 12.978 to 12.469 ms, put 13.592 to 12.403 ms, assess 13.039 to 12.645 ms, CPU 715.450 to 668.964 ms per 90-operation trial, process peak RSS 52044 to 51904 KiB, storage unchanged at 98304 bytes. All 4 new encoding compatibility tests passed. Local laboratory witness, not remote production latency; no IPC throughput claim.

## Limitations

No production security certification, physical non-rollback guarantee, production witness backend, trusted hardware, hardened key custody, complete crash/power-loss validation, secure erasure, multi-platform isolation, concurrent clone qualification, or authorization for live infrastructure. The laboratory witness can itself be replayed; protection depends on an independently protected authority. Legacy direct APIs are not deployment boundaries. Fixed backup slot and bounded RPC frames are experimental. No automatic clearing or retry of ambiguous operations. No complete third-party license or full history secret audit is claimed. QryptPath code is MIT; optional dependencies retain their own licenses.

## Publication gate

Verify version and attribution metadata, review archival tree and dependency notices, and target the exact approved release commit. Do not label the 584 passed tests as a fresh run on the metadata-only release commit. Do not claim a tag, GitHub release, DOI or package exists before independent verification.
