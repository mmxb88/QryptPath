# QryptPath — post-quantum cybersecurity and migration research

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

**Open-source defensive cybersecurity research · Experimental · Offline · Not production-certified**

**[Project website / Site officiel](https://mmxb88.github.io/QryptPath/)** · **[Try the demo / Démonstration](https://mmxb88.github.io/QryptPath/demo.html)**

## Latest experimental release / Dernière version expérimentale

[**QryptPath 0.1.0 Alpha 17 — Experimental Post-Quantum Security Research**](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.17) · Published 2026-12-05 (Quebec) · MIT.

- [Verified source archive](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.17/qryptpath-0.1.0-alpha.17.tar.gz) · [SHA-256 manifest](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.17/SHA256SUMS.txt)
- Exact release commit: `e3bfb7868efd0dd8f8d46bc9f2247857f64f5b7f`.
- [Consolidated qualification](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.17/docs/ALPHA17-GLOBAL-QUALIFICATION.md): 1,595 successful executions / 1,609 scheduled, 14 expected skips, zero failures/errors, eight successful jobs. Counts include repeated platform/profile executions, not distinct tests.
- [Release preflight](https://github.com/mmxb88/QryptPath/actions/runs/47588584308): 21/21 targeted tests, 458 source files verified, deterministic archive. [Publication and download verification](https://github.com/mmxb88/QryptPath/actions/runs/47589248031): successful.
- New laboratory profiles: NV history recovery, coordinated SQLite witness recovery, signed CRL recovery, strict PQ TLS recovery, four-UID recoverable encrypted integration and synthetic Windows TPM reporting. Byte-identical encrypted restoration demonstrated on synthetic data.
- Retained [TPM identity evidence](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-EK-EVIDENCE.md), [signed PCR quotes](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-PCR-QUOTE.md), [protected NV](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-PROTECTED-NV.md) and [combined encrypted security](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-NATIVE-COMBINED-VALIDATION.md).
- Portable core: 227/227 each on Linux, Windows and macOS ARM64. POSIX authority: 32/32 each on Linux and macOS. Windows TPM report: 12/12 synthetic tests, no device query. These do not qualify native PQ/SQLCipher/TPM profiles on Windows or macOS.
- [MSP evaluation protocol](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-MSP-EVALUATION.md): synthetic evaluation only; no independent evaluator endorsement.

**Limitations / Limites :** experimental source, synthetic data only. No physical TPM, actual power loss, malicious host resistance, trusted manufacturer provenance, independent audit or production certification qualified. Full simulator/local rollback remains a demonstrated limitation. Recovery is explicit and limited to NV history, SQLite witness and CRL registry, not interrupted application CAS or SQLCipher mutations. Trusted exclusive writer and separately protected keys required. The default branch remains the historical research baseline; advanced source is in the release archive. No DOI claimed.

Previous releases: [Alpha 16](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.16) · [Alpha 15](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.15) · [Alpha 14](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14).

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
