# QryptPath — post-quantum cybersecurity and migration research

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

**Open-source defensive cybersecurity research · Experimental · Offline · Not production-certified**

**[Project website / Site officiel](https://mmxb88.github.io/QryptPath/)** · **[Try the demo / Démonstration](https://mmxb88.github.io/QryptPath/demo.html)**

## Latest experimental release / Dernière version expérimentale

[**QryptPath 0.1.0 Alpha 16 — Experimental Post-Quantum Security Research**](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.16) · Published 2026-12-05 · MIT.

- [Verified source archive](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.16/qryptpath-0.1.0-alpha.16.tar.gz) · [SHA-256 manifest](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.16/SHA256SUMS.txt)
- Exact release commit: `af5a001fc7b80c19a18cb3a2ee7fb3b7d31b9740`.
- [Consolidated qualification](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-GLOBAL-QUALIFICATION.md): 1,519 successful executions / 1,533 scheduled, 14 expected skips, zero failures/errors, seven successful jobs. Counts include repeated platform/profile executions.
- [Release preflight](https://github.com/mmxb88/QryptPath/actions/runs/47584772751): 21/21 targeted tests, 432 source files verified, deterministic archive. [Publication and download verification](https://github.com/mmxb88/QryptPath/actions/runs/47584897979): successful.
- [TPM identity evidence](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-EK-EVIDENCE.md) · [Credential activation](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-CREDENTIAL-ACTIVATION.md) · [Signed PCR quotes](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-PCR-QUOTE.md) · [Protected NV](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-PROTECTED-NV.md).
- [Native NV paired benchmark](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-TPM-NATIVE-NV-PERFORMANCE.md): median read latency reduced 80.7%, CAS latency 82.2%, in the first paired SWTPM benchmark only.
- [Combined native encrypted security](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-NATIVE-COMBINED-VALIDATION.md): 10/10, SQLCipher 4.20.0, strict hybrid mutual TLS, ML-DSA-65 CRLs, native simulator NV-anchored registry, byte-identical restoration.
- [MSP evaluation protocol](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.16/docs/ALPHA16-MSP-EVALUATION.md): synthetic evaluation only; no independent evaluator endorsement.
- Portable core: 227/227 each on Ubuntu, Windows Server 2025 and macOS ARM64. POSIX authority: 32/32 each on Linux and macOS. These do not qualify native PQ/SQLCipher/TPM profiles on Windows or macOS.

**Limitations / Limites :** experimental source, synthetic data only. No physical TPM, measured boot provenance, independent security audit or production certification. Full simulator-state rollback remains a demonstrated limitation. PCR quote and NV profiles are separate; NV anchors the CRL registry, not every application transaction. The default branch remains the historical research baseline; the advanced source is in the release archive. No DOI claimed.

Previous releases: [Alpha 15](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.15) · [Alpha 14](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.14) · [Alpha 13 offline MSP demo](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-msp-demo.html).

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
