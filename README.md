# QryptPath — post-quantum cybersecurity and migration research

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**Founded by Maher Daoud-Brikci** · © 2026 Maher Daoud-Brikci · [MIT License](LICENSE)

**Open-source defensive cybersecurity research · Experimental · Offline · Not production-certified**

**[Project website / Site officiel](https://mmxb88.github.io/QryptPath/)** · **[Try the demo / Démonstration](https://mmxb88.github.io/QryptPath/demo.html)**

## Latest experimental release / Dernière version expérimentale

[**QryptPath 0.1.0 Alpha 13 — Experimental Security Research**](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.13) · Published 2026-12-05 · MIT.

Alpha 13 is the separately published experimental source, not the code on this default branch. It includes evidence-aware post-quantum migration planning, SQLCipher-encrypted MSP portfolio and backup-key policy, AES-256-GCM encrypted backup envelopes, offline restore, Linux UID-separated service prototypes, and an external exact-state replay witness contract.

- [Download the experimental release](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.13)
- [Interactive bilingual MSP demo (offline HTML)](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-msp-demo.html) — 20 synthetic engine-computed scenarios, 10 targeted tests passed, deterministic build; [checksums](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-demo-SHA256SUMS.txt) · [MIT notice](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.13/qryptpath-alpha13-demo-LICENSE.txt) · [build evidence](https://github.com/mmxb88/QryptPath/actions/runs/47549660272). Download and open locally, or [try the hosted simulator](https://mmxb88.github.io/QryptPath/demo.html). [Live HTTPS and Chrome qualification](https://github.com/mmxb88/QryptPath/actions/runs/47550477395): 80/80 language/viewport/scenario combinations; exact deployed demo hash matched. No physical mobile-device qualification.
- [Qualification and limitations](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.13/docs/ALPHA13-VALIDATION.md): 584 passed, 14 excluded on the R5.54 parent; 23 additional targeted checks passed on the exact release source.
- [Independent regression](https://github.com/mmxb88/QryptPath/actions/runs/47548025894) · [Release preflight](https://github.com/mmxb88/QryptPath/actions/runs/47548943803)
- [Performance benchmark](https://github.com/mmxb88/QryptPath/actions/runs/47547793997): synthetic witnessed SQLCipher workload, median write latency −8.75%, CPU time −6.50%.

La version Alpha 13 est une préversion de recherche, non certifiée pour la production. Le témoin anti-rejeu indépendant n'a pas de backend matériel ou distant qualifié; les tests Linux ne qualifient ni Windows ni macOS. Aucune donnée réelle ni mise en production n'est autorisée par ces résultats.

**For MSPs, security architects and researchers:** [Bilingual Alpha 13 evaluation guide](docs/ALPHA13-MSP-EVALUATION.md) — exact release quickstart, synthetic-data evaluation, qualification evidence and independent migration guidance.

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
