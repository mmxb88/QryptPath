# QryptPath — post-quantum cybersecurity and migration research

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

**Open-source defensive cybersecurity research · Experimental · Offline · Not production-certified**

**[Project website / Site officiel](https://mmxb88.github.io/QryptPath/)** · **[Try the demo / Démonstration](https://mmxb88.github.io/QryptPath/demo.html)**

## Latest experimental release / Dernière version expérimentale

[**QryptPath 0.1.0 Alpha 15 — Experimental Post-Quantum Security Research**](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.15) · Published 2026-12-05 · MIT.

- [Verified source archive](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.15/qryptpath-0.1.0-alpha.15.tar.gz) · [SHA-256 manifest](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.15/SHA256SUMS.txt)
- Exact release commit: `0c6f427fb7fbd2546c604192ef9d358e2f69bf33`.
- [Consolidated qualification](docs/ALPHA15-GLOBAL-QUALIFICATION.md): 1,439 successful executions / 1,453 scheduled, 14 expected skips, zero failures/errors. Counts include repeated platform/profile executions.
- [Release preflight](https://github.com/mmxb88/QryptPath/actions/runs/47576157766): 21/21 targeted tests, 400 source files verified, deterministic archive. [Publication and download verification](https://github.com/mmxb88/QryptPath/actions/runs/47576274486): successful.
- [Combined encrypted security](docs/ALPHA15-COMBINED-SECURITY-VALIDATION.md): SQLCipher 4.20.0, strict mutual hybrid TLS, ML-DSA-65 CRLs and simulator-anchored registry; byte-identical encrypted restoration.
- [CRL rollback](docs/ALPHA15-PQC-CRL-ROLLBACK-VALIDATION.md) · [TPM simulator](docs/ALPHA15-TPM-SIM-VALIDATION.md) · [TPM CRL integration](docs/ALPHA15-TPM-CRL-VALIDATION.md).
- [Independent ML-DSA signatures](docs/ALPHA15-INDEPENDENT-MLDSA-VALIDATION.md) · [PKI](docs/ALPHA15-INDEPENDENT-PKI-VALIDATION.md) · [Mutual TLS](docs/ALPHA15-MUTUAL-TLS-VALIDATION.md) · [Reverse mutual TLS](docs/ALPHA15-REVERSE-MUTUAL-TLS-VALIDATION.md).
- Portable core: 227/227 each on Ubuntu, Windows Server 2025 and macOS ARM64. POSIX authority: 32/32 each on Linux and macOS. These do not qualify native PQ/SQLCipher/TPM profiles on Windows or macOS.

**Limitations / Limites :** experimental source, synthetic data only. No physical TPM, independent security audit or production certification. Full simulator-state rollback remains a demonstrated limitation. The default branch remains the historical research baseline; the advanced source is in the release archive. No DOI claimed.

Previous releases: [Alpha 14](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) · [Alpha 13 offline MSP demo](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-msp-demo.html).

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
