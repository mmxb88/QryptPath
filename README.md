# QryptPath — post-quantum cybersecurity and migration research

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

**Open-source defensive cybersecurity research · Experimental · Offline · Not production-certified**

**[Project website / Site officiel](https://mmxb88.github.io/QryptPath/)** · **[Try the demo / Démonstration](https://mmxb88.github.io/QryptPath/demo.html)**

## Latest experimental release / Dernière version expérimentale

[**QryptPath 0.1.0 Alpha 14 — Experimental Security Research**](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) · Published 2026-12-05 · MIT.

Alpha 14 is the separately published experimental source, not the historical code on this default branch. It extends Alpha 13 with an isolated Linux witness authority, witnessed SQLCipher portfolio/backup integration, full-state external anchoring, pinned mutual TLS 1.3 transport, TCP latency optimization and non-authorizing interruption diagnostics.

- [Download Alpha 14 source](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14)
- [Qualification and limitations](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.14/docs/ALPHA14-VALIDATION.md): 631 passed, 14 excluded on R6.7; 32 targeted checks passed on the exact released source.
- [Global regression](https://github.com/mmxb88/QryptPath/actions/runs/47557101287) · [Release preflight](https://github.com/mmxb88/QryptPath/actions/runs/47557389662)
- [Portable core qualification](docs/ALPHA14-PORTABLE-CORE-VALIDATION.md): 227/227 tests each on Ubuntu 24.04 x86-64, Windows Server 2025 AMD64 and macOS 26.7.2 ARM64 (681 executions). Does not qualify OS-specific storage or isolation.
- Alpha 15 candidates: [POSIX authority](docs/ALPHA14-POSIX-AUTHORITY-VALIDATION.md) (32/32 Linux and macOS each; unchanged engine, portable assertion) and [Windows native metadata laboratory](docs/ALPHA15-WINDOWS-METADATA-VALIDATION.md) (synthetic native certificate aggregation and 7/7 parser tests). No Windows storage/ACL isolation or actual customer certificate collection qualified.
- Alpha 15 cryptographic research: [independent ML-DSA-65 signatures](docs/ALPHA15-INDEPENDENT-MLDSA-VALIDATION.md) (8/8, both directions OpenSSL/OpenJDK SUN) and [independent ML-DSA-65 PKI](docs/ALPHA15-INDEPENDENT-PKI-VALIDATION.md) (10/10, OpenSSL-issued synthetic chain verified by both). [Independent hybrid TLS 1.3 with ML-DSA-65](docs/ALPHA15-INDEPENDENT-TLS-VALIDATION.md) (9/9 tests, BCJSSE client / OpenSSL server, exact negotiated group and signature IDs). [Reverse independent TLS](docs/ALPHA15-REVERSE-TLS-VALIDATION.md) (7/7 new tests plus 9/9 unchanged forward regression) qualifies both client/server role assignments. [Mutual ML-DSA-65 TLS](docs/ALPHA15-MUTUAL-TLS-VALIDATION.md) (6/6 new tests, 16/16 retained regressions) qualifies OpenSSL client / BCJSSE server with both CertificateVerify signatures and explicit client authorization. [Reverse mutual ML-DSA-65 TLS](docs/ALPHA15-REVERSE-MUTUAL-TLS-VALIDATION.md) (6/6 corrected tests, 22/22 retained cases in the preceding campaign) qualifies the other role assignment with native OpenSSL server and BCJSSE client. Both mutual role assignments are now qualified in synthetic loopback laboratories. [Native PQ authority transport](docs/ALPHA15-PQC-AUTHORITY-VALIDATION.md) (16/16 integration cases and 12/12 legacy regressions) qualifies the existing R6 exact-state read/CAS contract over strict mutual hybrid TLS in an opt-in laboratory adapter. [Encrypted portfolio and backup/restore with PQ authority](docs/ALPHA15-PQC-ENCRYPTED-ROUNDTRIP-VALIDATION.md) (6/6) qualifies the complete synthetic SQLCipher roundtrip with four distinct active UIDs and eight exact external state transitions. [Mandatory ML-DSA CRL validation](docs/ALPHA15-PQC-CRL-VALIDATION.md) (9/9) qualifies synthetic direct-root mutual TLS certificate revocation before authority dispatch. [Persistent CRL rollback guard](docs/ALPHA15-PQC-CRL-ROLLBACK-VALIDATION.md) (9/9) qualifies signed monotone rotation and replay refusal while the authenticated reference registry remains intact. Simultaneous registry/CRL rollback, intermediate-CA CRL bundles, resumption controls, independent-provider authority RPC and hardware permanence remain unqualified.
- Supplemental qualification: [PQC](docs/ALPHA14-PQC-LOCAL-VALIDATION.md) and [PDF](docs/ALPHA14-PDF-VALIDATION.md) cover all 14 originally excluded cases. Cumulative coverage: 645/645 distinct cases across three campaigns, not a single combined run. PDF matrix: 40/40 deterministic bilingual fictional reports; structural/text validation, not visual or production assurance.
- [Paired TCP benchmark](https://github.com/mmxb88/QryptPath/actions/runs/47556598270): 480 synthetic operations; at 64 scopes, median loopback read/CAS latency reduced about 93.5%, CPU time 24.7%. No WAN or production throughput claim.
- [Alpha 13 interactive bilingual MSP demo (offline HTML)](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-msp-demo.html) — 20 synthetic engine-computed scenarios, 10 targeted tests passed, deterministic build; [checksums](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-demo-SHA256SUMS.txt) · [MIT notice](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-demo-LICENSE.txt) · [build evidence](https://github.com/mmxb88/QryptPath/actions/runs/47549660272). Download and open locally, or [try the hosted simulator](https://mmxb88.github.io/QryptPath/demo.html). [Live HTTPS and Chrome qualification](https://github.com/mmxb88/QryptPath/actions/runs/47550477395): 80/80 language/viewport/scenario combinations; exact deployed demo hash matched. No physical mobile-device qualification.

La version Alpha 14 reste expérimentale. Le transport TLS est qualifié en boucle locale, pas sur une autorité physiquement distante. Le rejeu simultané des deux stockages demeure possible. Les tests Linux ne qualifient ni Windows ni macOS; aucune activation en production ni reprise automatique n'est autorisée.

**For MSPs, security architects and researchers:** [Alpha 14 release evidence](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.14/docs/ALPHA14-VALIDATION.md) · [Bilingual Alpha 13 evaluation guide](docs/ALPHA13-MSP-EVALUATION.md) for the existing simulator.

## Présentation / Overview

QryptPath, fondé par Maher Daoud-Brikci, est un projet de recherche open source sur la cybersécurité post-quantique, la crypto-agilité et la planification de migration cryptographique pour les fournisseurs de services informatiques (MSP).

QryptPath, founded by Maher Daoud-Brikci, is an open-source defensive cybersecurity research project for post-quantum cryptography (PQC), crypto-agility, cryptographic inventory and migration planning.

QryptPath explores evidence-aware, dependency-constrained post-quantum migration for MSPs. The prototype consumes an explicitly provided, single-tenant JSON inventory, classifies a finite algorithm vocabulary by cryptographic role and computes a dependency-only critical-path lower bound. It evaluates a scenario interval for confidentiality-related timing risk. It does not scan, validate cryptographic implementations, perform cryptography or certify compliance. Unknown and reported PQC are not proof of security.

## Historical research baseline (main)

The default branch contains the early research prototype. The current advanced release is linked above. Earlier work is preserved in the [R5.12 experimental candidate](https://github.com/mmxb88/QryptPath/tree/r5.12-msp-witness-candidate), including constrained scheduling, laboratory TLS interoperability, scoped MSP portfolios, state integrity and checkpoint verification. The R5.12 historical test campaign recorded 288 passing tests; see [its validation notes](https://github.com/mmxb88/QryptPath/blob/r5.12-msp-witness-candidate/docs/R5-MSP-WITNESS.md). These results are laboratory evidence, not independent certification.

## Run from repository root (Python 3.10+, no external dependencies)

```sh
python -m unittest discover -s tests -v
python -m qryptpath examples/synthetic.json --horizon 60 180
```

The horizon is an illustrative user-supplied interval in months, not a forecast. The input is synthetic. Dependencies mean 'must complete before'; durations are estimated. The schedule assumes unlimited resources and does not imply a deployable plan. The criticality field is preserved but does not yet optimize order. References are opaque identifiers, not authenticated evidence. Do not supply secrets or real customer identifiers.

See `docs/RESEARCH.md`, `docs/ROADMAP.md`, `SECURITY.md`, and `docs/VALIDATION.md`. QryptPath project code is licensed under MIT; see [LICENSE](LICENSE), [AUTHORS.md](AUTHORS.md) and [CITATION.cff](CITATION.cff). No GitHub Actions workflows are included in the historical main source; the experimental release has branch-specific qualification workflows.

## Citation and attribution

Suggested citation: Daoud-Brikci, Maher (2026). *QryptPath: Post-Quantum Cybersecurity and Migration Research*. MIT-licensed research software. https://github.com/mmxb88/QryptPath

Machine-readable metadata: [CodeMeta](codemeta.json) · [Project identity](ownership.json) · [Citation File Format](CITATION.cff).

## Research software archiving

The [archival preparation guide](docs/ARCHIVAL.md) describes the proposed Zenodo workflow and exact experimental source reference. The repository includes [Zenodo metadata](.zenodo.json) for author attribution. No DOI is claimed until an archival record has been independently verified.
