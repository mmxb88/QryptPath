# QryptPath 0.1.0 Alpha 14 — Experimental Security Research

Founder: Maher Daoud-Brikci. Copyright (c) 2026 Maher Daoud-Brikci. MIT.
Proposed tag v0.1.0-alpha.14; source-only prerelease, not latest stable.

## Qualified functional source

Exact R6.7 commit: 465187bbfac0529538de7ab7bd0bf778134a2286.
[Global Linux qualification](https://github.com/mmxb88/QryptPath/actions/runs/47557101287):
645 discovered, 631 passed, 14 skipped, zero failures/errors.
Baseline 496/510 (14 skips), SQLCipher 83/83, UID and replay 52/52.
Total test execution 33.200786928 seconds. CPython 3.12 Linux,
SQLCipher 4.20.0 Community. Same 5 PDF and 9 specialized opt-in PQC
exclusions as Alpha 13; no new exclusions. The release metadata commit
is distinct from the qualified source, with version-only Python change.

## Changes since Alpha 13

- [R6.1](https://github.com/mmxb88/QryptPath/actions/runs/47552865297):
  UID-scoped persistent exact CAS authority, authenticated private state.
- [R6.2](https://github.com/mmxb88/QryptPath/actions/runs/47553403380):
  witnessed SQLCipher portfolio and backup-policy integration, offline
  bootstrap, three non-root UID roundtrip.
- [R6.3](https://github.com/mmxb88/QryptPath/actions/runs/47554981653):
  full-state external commitment, same-counter divergence detection,
  fail-closed external/local ordering, dual-rollback negative control.
- [R6.4](https://github.com/mmxb88/QryptPath/actions/runs/47555772636):
  actual TLS 1.3 mutual authentication on loopback, pinned leaf certificates,
  fixed identity, no blind retry, enrollment or reset.
- [R6.5b](https://github.com/mmxb88/QryptPath/actions/runs/47556598270):
  TCP_NODELAY on both peers, all 23 focused regressions passed.
  Paired benchmark 480 operations, 240 commits, 12 processes. At 64 scopes,
  median read 43.867761 to 2.8467125 ms, CAS 132.333749 to 8.6290805 ms,
  CPU 307.192024 to 231.253876 ms per 40 operations. Roughly 93.5%
  lower median latency, 24.7% lower CPU time, 15.3x shorter wall time
  in this loopback workload, not WAN or production performance.
- [R6.6](https://github.com/mmxb88/QryptPath/actions/runs/47556953139):
  non-authorizing diagnostics, no logical state writes or automatic repair.

## Limits

No independently hosted authority or hardware anti-rollback qualification.
Simultaneous rollback of both authority stores remains possible. Real TLS
loopback uses classical RSA laboratory certificates; no new PQC TLS
authentication claim. No production security audit, certification, physical
power-loss validation, automatic recovery, hardened key custody, secure
erasure, cross-platform isolation, or authorization for live deployment.
Legacy APIs remain and are not deployment boundaries. Trusted quiescent
bootstrap, exclusive writers, protected independent identity and state are
required. No customer data. Optional dependencies retain separate licenses.

## Publication gate

Verify exact source, metadata, archive, targeted tests and attribution.
No production activation, PyPI publication, or DOI claim. No claim that the
631 tests were freshly executed on a later metadata-only commit.
