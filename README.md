<p align="center">
  <img src="docs/media/qryptpath-hero.svg" alt="QryptPath — Post-quantum migration intelligence" width="1000">
</p>

<p align="center">
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-263b4e?style=flat-square"></a>
  <a href="https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts"><img alt="Windows x64 pilot preview" src="https://img.shields.io/badge/Windows-x64%20pilot-263b4e?style=flat-square"></a>
  <a href="https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.18"><img alt="Alpha 18 research" src="https://img.shields.io/badge/research-Alpha%2018-263b4e?style=flat-square"></a>
  <a href="SECURITY.md"><img alt="Experimental, not production certified" src="https://img.shields.io/badge/status-experimental-536779?style=flat-square"></a>
</p>

<p align="center">
  <strong>Know what needs to change before you change it.</strong><br>
  Open-source cryptographic inventory, evidence-aware migration planning and defensive security research for MSPs and infrastructure teams.
</p>

<p align="center">
  <a href="https://mmxb88.github.io/QryptPath/">Website</a> &nbsp;·&nbsp;
  <a href="https://mmxb88.github.io/QryptPath/demo.html">Interactive demo</a> &nbsp;·&nbsp;
  <a href="#get-started">Get started</a> &nbsp;·&nbsp;
  <a href="#qualification-and-evidence">Evidence</a> &nbsp;·&nbsp;
  <a href="#français">Français</a>
</p>

> **Experimental evaluation software.** Use fictional data only. No production certification, independent security audit or automatic cryptographic remediation is claimed.

## Why QryptPath?

A post-quantum transition is not simply an algorithm substitution. Organizations must understand where cryptography is used, how long confidentiality matters, which systems depend on one another and which observations are supported by evidence.

QryptPath brings those questions into a structured local assessment workflow. It helps an MSP or infrastructure team turn a supplied inventory into a reviewable set of migration priorities and timing scenarios, rather than treating a reported algorithm name as proof of security.

| Operational question | QryptPath capability |
| --- | --- |
| What cryptography is in use? | Import structured CSV/JSON inventories; distinguish algorithms and cryptographic roles. |
| Where should the review begin? | Classify known, unknown and reported PQC; use criticality and confidentiality timing as review inputs. |
| What depends on what? | Dependency-aware analysis and a critical-path lower bound; flag malformed or cyclic input. |
| How can I communicate the findings? | Local HTML/JSON assessment reports; bilingual HTML in the pilot. |
| How can I track changes? | Local MSP workspace, revision history and comparison in the pilot source. |
| How can sensitive state be protected? | Separately qualified encrypted-workspace, backup/restore and experimental integrity profiles. |

## Explore the workflow

<img src="docs/media/migration-workflow.svg" width="1000" alt="Four stages: inventory, classify, prioritize, report.">

The planner accepts operator-provided inventory data. Optional, authorized read-only observations are separate from the planning inventory; no automatic merging or unrestricted scanning is implied. Review priorities are heuristics, the critical path is a dependency-only lower bound, and a user-selected quantum-risk horizon is a scenario assumption rather than a forecast.

**Illustrative use case.** An MSP imports a fictional client's public-key and signature inventory, records evidence references, models dependencies, compares confidentiality timing with a hypothetical horizon and exports a report for human review. The tool does not replace the affected certificates, protocols or keys.

## Get started

Choose the distribution that matches your objective. Both are experimental, not stable production releases.

| | Windows MSP Pilot | Alpha 18 research |
| --- | --- | --- |
| Intended audience | MSP evaluators, IT administrators | Security researchers, developers |
| Distribution | Portable Windows x64 ZIP | Reproducible source archive |
| Release | [0.1.0-pilot.1](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) | [0.1.0-alpha.18](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.18) |
| Focus | Local assessment, desktop, encrypted workspace profile | PQC interoperability, state integrity and recovery |
| Maturity | Unsigned single-operator preview | Synthetic laboratory research |

### Windows — portable pilot

**[Download Windows x64 ZIP](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip)** · [SHA-256 manifest](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts)

1. Download the archive and verify its SHA-256 against the release manifest.
2. Extract the entire QryptPath folder and run `QryptPath.exe`.
3. Begin with fictional assessment data. Keep data and keys outside the application directory.

Windows x64 and the current Microsoft Visual C++ v14 x64 runtime are required; no separate Python installation is needed. The binary is unsigned, Windows 10 clean-install qualification is not established, and a hash is not a code-signing certificate. Do not bypass OS security protections.

### Portable research baseline

The default branch intentionally preserves the early research core. Clone it for a minimal Python 3.10+ demonstration with no external packages:

```sh
git clone https://github.com/mmxb88/QryptPath.git
cd QryptPath
python -m unittest discover -s tests -v
python -m qryptpath examples/synthetic.json --horizon 60 180
```

The horizon values are hypothetical months, not a predicted date for quantum capability. For the advanced code, use the appropriate release source, not the default branch.

**Advanced source:** [Alpha 18 source archive](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.18/qryptpath-0.1.0-alpha.18.tar.gz) · [SHA-256 manifest](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.18/SHA256SUMS.txt) · [Pilot source quickstart](https://github.com/mmxb88/QryptPath/blob/v0.1.0-msp-pilot.1-win-lts/docs/MSP-PILOT-QUICKSTART.md). Some sections of the quickstart describe source-only candidates, not the frozen Windows executable.

## Security architecture

<img src="docs/media/security-profiles.svg" width="1000" alt="Separate Windows pilot and Alpha 18 laboratory profiles, with their respective security components.">

QryptPath deliberately separates migration assessment from experimental cryptographic protection. A qualified component is not proof of an independently secure system.

| Profile | Technical scope | Boundary |
| --- | --- | --- |
| Portable assessment | CSV/JSON, role classification, dependency graph, scenario analysis | No cryptographic replacement or implementation certification |
| Windows pilot | Read-only certificate collection, DPAPI, SQLCipher Community 4.21.0, local locking, backup/restore | Single trusted operator; unsigned; exports may be plaintext |
| Alpha 18 research | Hybrid mutual TLS laboratory profiles, ML-DSA-65 signatures/challenges, persistent SQLite authority, simulated TPM NV, SQLCipher integration | Synthetic profiles; no physical TPM or malicious-host guarantee |
| Recovery research | Authenticated checkpoint comparison, explicit coordinated recovery | Full simulator/authority rollback remains possible; interrupted application mutations are not automatically recovered |

The Windows release uses CPython 3.14.10 and OpenSSL 3.5.9, with SQLCipher Community 4.21.0 built against OpenSSL 3.5.10. DPAPI-only keys may be unrecoverable after loss of the Windows account or machine; protect independent recovery material as appropriate. Do not assume source files or exported reports are encrypted.

## Qualification and evidence

### Alpha 18 — consolidated laboratory campaign

| Result | Recorded value |
| --- | ---: |
| Successful executions | **1,684** |
| Scheduled executions | 1,698 |
| Expected skips | 14 |
| Failures / errors | 0 |
| Successful jobs | 8 |

| Profile | Passed / scheduled |
| --- | ---: |
| Historical baseline | 496 / 510 |
| SQLCipher 4.20.0 | 83 / 83 |
| Separate-UID historical | 52 / 52 |
| Portable Linux, Windows, macOS | 681 / 681 |
| POSIX Linux and macOS | 64 / 64 |
| Native experimental | 296 / 296 |
| Windows TPM synthetic | 12 / 12 |

Counts include repeated platform/profile executions, not 1,684 distinct test cases. Portable platform coverage does not establish native PQC/SQLCipher/TPM qualification on Windows or macOS.

[Campaign logs](https://github.com/mmxb88/QryptPath/actions/runs/47595726144) · [Consolidated qualification](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.18/docs/ALPHA18-GLOBAL-QUALIFICATION.md) · [Freshness scope](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.18/docs/ALPHA18-FRESHNESS-SCOPE.md) · [Archive preflight: 21/21, 478 files](https://github.com/mmxb88/QryptPath/actions/runs/47596272717).

Exact tested source: `b245f80945a6de94169a22acabb125f4734b534c` · Release source: `d008a35b669de9344b8dd69b8040d25d0b7c5e2c`.

### Windows pilot — separately qualified

| Evidence | Scope |
| --- | --- |
| [Native admission](https://github.com/mmxb88/QryptPath/actions/runs/47605084849) | 61 tests; synthetic bidirectional database compatibility |
| [Frozen executable](https://github.com/mmxb88/QryptPath/actions/runs/47605889930) | 61 tests; DPAPI, SQLCipher, backup/restore, locking, read-only certificate collection |
| [Exact archive preflight](https://github.com/mmxb88/QryptPath/actions/runs/47605972980) | Packaging verification |
| [Upstream wheel attestation](https://github.com/mmxb88/QryptPath/actions/runs/47606149752) | Native binary matching |

Binary application source: `2f4cebd321f18aab4062c6930108303ebe0220d0`. The release also contains later packaging/license documentation. Do not add these counts to the Alpha 18 campaign as if they were unique tests.

## Research boundaries and roadmap

**Demonstrated:** documented laboratory migration analysis, cryptographic interoperability, encrypted storage and recovery exercises, and a downloadable Windows evaluation pilot.

**Not established:** independent production security audit, physical TPM protection, physical power-loss resilience, malicious-host resistance, secure erasure, complete anti-rollback guarantee, compliance certification or production multi-user service. The same-UID laboratory adapter is not an independent isolation boundary. Reported PQC is not proof of security.

Future research priorities include independent review, stronger trust boundaries, real hardware qualification, native cross-platform evidence and controlled MSP evaluation. These are goals, not shipped features.

[Research methodology](docs/RESEARCH.md) · [Historical roadmap](docs/ROADMAP.md) · [Validation](docs/VALIDATION.md) · [Security policy](SECURITY.md) · [All releases](https://github.com/mmxb88/QryptPath/releases).

## Français

**QryptPath** est un logiciel expérimental de cybersécurité défensive et de planification de migration post-quantique, conçu pour les fournisseurs de services informatiques (MSP), les administrateurs et les équipes de sécurité.

Il aide à inventorier les usages cryptographiques, identifier les éléments à examiner, analyser les dépendances, modéliser des scénarios de confidentialité et produire des rapports locaux. Il ne modifie pas automatiquement les systèmes et ne certifie pas leur sécurité.

- [Pilote Windows x64](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) : aperçu portable, non signé, pour un opérateur.
- [Alpha 18](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.18) : recherche avancée, 1 684 exécutions réussies sur 1 698 planifiées, dont 14 exclusions attendues.
- [Démonstration](https://mmxb88.github.io/QryptPath/demo.html) : découvrir le flux d'évaluation.

Utiliser uniquement des données fictives. Les profils expérimentaux ne constituent ni une certification, ni une preuve de résistance à un hôte compromis.

## Citation, authorship and license

Founded and authored by **Maher Daoud-Brikci**. Copyright © 2026 Maher Daoud-Brikci.

Suggested citation: Daoud-Brikci, Maher (2026). *QryptPath: Post-Quantum Cybersecurity and Migration Research*. MIT-licensed research software. https://github.com/mmxb88/QryptPath

[MIT License](LICENSE) · [Authors](AUTHORS.md) · [CITATION.cff](CITATION.cff) · [CodeMeta](codemeta.json) · [Project identity](ownership.json) · [Archival preparation](docs/ARCHIVAL.md).

Third-party runtime materials retain their respective licenses. No DOI is asserted without a verified archival record.

---

<p align="center"><sub>QryptPath · Defensive cybersecurity research · Evidence before claims</sub></p>
