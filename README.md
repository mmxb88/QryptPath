<p align="center"><img src="docs/media/qryptpath-hero.svg" alt="QryptPath — Cryptographic migration and assurance" width="1100"></p>

<h3 align="center">Turn cryptographic uncertainty into a migration strategy.</h3>

<p align="center"><a href="https://mmxb88.github.io/QryptPath/">Website</a> · <a href="https://mmxb88.github.io/QryptPath/fr.html">Français</a> · <a href="#get-qryptpath">Get QryptPath</a> · <a href="docs/CAPABILITIES.md">Technical reference</a> · <a href="LICENSE">MIT</a></p>

**QryptPath is an open-source decision-support platform for cryptographic and post-quantum migration, designed for managed service providers, infrastructure architects and security teams.** It connects inventory evidence, dependency-aware assessment and protected local assessment history. Advanced planning, interoperability and assurance mechanisms extend this foundation in separate research profiles.

The post-quantum transition requires more than identifying classical algorithms. Teams must understand which services depend on them, when sensitive data may be exposed, which replacements are compatible, what resources are available and how to preserve a trustworthy record of decisions.

QryptPath addresses those questions through four complementary capabilities. For evaluation today, start with the [guided public assessment](docs/MSP-EVALUATION-PATH.md) using the portable planning engine, or use the separate Windows pilot to import an inventory, review dependency-based timing exposure, compare revisions and export a report. Advanced capabilities below describe research, not additional features of that binary.

## Understand. Plan. Assure.

<img src="docs/media/migration-workflow.svg" width="1100" alt="Conceptual capability map: evidence, migration intelligence, interoperability and assurance.">

| Capability | What it brings to security teams |
| --- | --- |
| **Cryptographic visibility** | Classify key establishment, signatures and symmetric cryptography from structured inventories; separate reported capability, configuration and negotiation; identify missing or divergent evidence. |
| **Migration intelligence** | Model dependencies, confidentiality lifetimes, criticality, approved alternatives, resource calendars, budgets and compatibility. Explore recovery and rollback scenarios before changes are considered. |
| **Cryptographic interoperability (research)** | Research hybrid TLS, ML-KEM key establishment and ML-DSA authentication against independent implementations, including negative trust and downgrade controls. |
| **Assessment assurance** | Protect local portfolios and assessment history through encrypted storage, key separation, authenticated audit receipts, checkpoint comparison and controlled recovery research. |

The desktop preview delivers local inventory, basic dependency-aware assessment, reporting and encrypted workspace controls. Advanced scheduling, interoperability, service and audit mechanisms exist in separate experimental source profiles; they are not all integrated into the downloadable desktop binary.

## What can you do with the published pilot today?

- Import a fictional CSV or JSON inventory describing cryptographic roles, algorithms, dependencies, criticality and confidentiality lifetimes.
- Review classifications, dependency-based completion estimates and timing exposure under an explicitly chosen hypothetical quantum horizon. The critical path is a lower bound, not a staffed schedule; the review order is not an executable migration plan.
- Generate local assessment reports, compare saved inventory revisions and evaluate encrypted workspace, backup and restore controls. Read-only Windows certificate collection is included in the qualified frozen executable.

No automatic replacement of algorithms, network-wide discovery or multi-user service is provided by this desktop preview. Inputs and exported reports may remain plaintext; use fictional data only.

[Windows evaluation guide (EN/FR)](docs/WINDOWS-PILOT-EVALUATION.md) · [Published pilot scope and evidence](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) · [Source workflow guide (also describes source-only features)](https://github.com/mmxb88/QryptPath/blob/v0.1.0-msp-pilot.1-win-lts/docs/MSP-PILOT-QUICKSTART.md).

[Run the public planning engine with Python (EN/FR)](docs/QUICKSTART-CLI.md) — no Windows executable or third-party Python dependencies needed.

[Worked migration assessment (EN/FR)](docs/FIRST-MIGRATION-ASSESSMENT.md) — follow a fictional CA, gateway and VPN dependency chain, and interpret confidentiality timing margins.

## What makes the approach distinctive?

**Evidence before conclusions.** An algorithm name or a missing observation does not establish security. Typed evidence adapters and a unified graph distinguish reported observations, missing scopes and divergent values without silently choosing a winner.

**A migration is a system of constraints.** Experimental planners explore approved alternatives under precedence, budget, capacity, deadlines and declared compatibility. Recovery claims and rollback compatibility can block unsuitable alternatives. A bounded search that cannot find a solution is not treated as proof that none exists.

**Time matters.** The portable assessment estimates confidentiality timing exposure from data lifetime, dependency-constrained migration duration and an explicitly chosen hypothetical quantum horizon. The result is a scenario margin, not a prediction or a probability.

**Preserve the decision trail.** Research into encrypted workspaces, tenant-scoped access, authenticated receipts, audit continuity and separately protected checkpoints addresses the need to detect stale or divergent assessment history. Whole-authority rollback and privileged-host resistance remain outside the established guarantees.

## Who is it for?

| Audience | Intended benefit |
| --- | --- |
| Managed service providers | Structure separate client assessments, compare revisions and communicate migration priorities. |
| Infrastructure and PKI teams | Review cryptographic roles, certificate observations and dependencies before planning changes. |
| Security architects and governance teams | Explore migration trade-offs, uncertainty and recovery requirements with a documented decision trail. |
| Researchers | Reproduce bounded planning and PQC interoperability experiments with explicit threat models. |

## Get QryptPath

| Distribution | Availability |
| --- | --- |
| **Windows MSP Pilot** — local desktop preview | [Download Windows x64 ZIP](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip) · [SHA-256](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) |
| **Alpha 18 research source** | [Download source](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.18/qryptpath-0.1.0-alpha.18.tar.gz) · [SHA-256](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.18/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.18) |
| **Advanced Windows service and audit research** | [Experimental source](https://github.com/mmxb88/QryptPath/tree/6d92c0d4533be6937edc3f431cb27489ca0b79a3) · [Capability map](docs/CAPABILITIES.md). No released service binary. |

The Windows pilot is a portable, unsigned, single-operator evaluation release. Verify SHA-256, extract the entire folder and run `QryptPath.exe`. Windows x64 and the Microsoft Visual C++ v14 x64 runtime are required. Do not bypass security controls. [Pilot guide](https://github.com/mmxb88/QryptPath/blob/v0.1.0-msp-pilot.1-win-lts/docs/MSP-PILOT-QUICKSTART.md) includes separate source-only features.

**Research and evaluation only:** use fictional data. QryptPath does not automatically migrate live systems, certify compliance or guarantee security. No independent audit, production approval, physical TPM qualification, physical power-loss guarantee or complete rollback protection is established. The default branch preserves the historical portable core; advanced releases and pinned candidate source are separate.

## Evaluate with your team

Start with the [guided evaluation (EN/FR)](docs/MSP-EVALUATION-PATH.md) using the public source engine or the separate published Windows pilot and fictional inventory. Identify the assessment decision you want to improve, review the resulting report, and tell us which workflow is missing. We welcome non-binding interest in future guided evaluations, training and MSP integration.

[Share evaluation feedback (EN/FR)](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml) · [Evaluation guide](docs/WINDOWS-PILOT-EVALUATION.md).

Feedback is public. Do not submit client data, credentials, real infrastructure details or personal contact information. For vulnerability reports, follow [SECURITY.md](SECURITY.md). Professional services are being explored; no paid plan or service-level agreement is currently offered. The MIT source license remains unchanged.

## Technical reference

[Capability map and qualification evidence](docs/CAPABILITIES.md) · [Research methodology](docs/RESEARCH.md) · [Security policy](SECURITY.md) · [All releases](https://github.com/mmxb88/QryptPath/releases).

## Français

QryptPath est une plateforme open source d’aide à la décision pour la migration cryptographique et post-quantique. Il associe inventaire, analyse des dépendances, scénarios de transition post-quantique, recherche d’interopérabilité et conservation protégée des preuves. Le pilote Windows est disponible pour évaluation locale; les mécanismes avancés restent des profils de recherche distincts. [Découvrir QryptPath en français](https://mmxb88.github.io/QryptPath/fr.html) · [Évaluer QryptPath](docs/MSP-EVALUATION-PATH.md).

## Authorship

Founded and authored by **Maher Daoud-Brikci**. Copyright © 2026 Maher Daoud-Brikci. Authored source is [MIT licensed](LICENSE); third-party components retain their respective licenses. [CITATION.cff](CITATION.cff) · [AUTHORS.md](AUTHORS.md) · [CodeMeta](codemeta.json) · [Archival preparation](docs/ARCHIVAL.md).

## Related products by the same author

Independent products by Maher Daoud-Brikci. Each product has its own availability, licensing and qualification boundaries; no integration or shared production assurance is implied.

- [CTXVYR](https://ctxvyr-engine.maherdaoudbricki.workers.dev/) — Local-first project context, evidence tracking and context optimization for AI agents; experimental local MCP package.
- [AEVRIX](https://aevrix-vq0b.onrender.com/) — Typed computational language and execution platform for AI agents; public local MCP distribution, proprietary engine development.
- [Bastion Agent Defense](https://github.com/mmxb88/Bastion-Agent-Defense) — Experimental defensive endpoint observation and controls against automated abuse; alpha preview.
- [AxiomFlux](https://axiomflux-demo.cladgiant2.chatgpt.site/en/) — Experimental swap-quote simulation; no wallet required for the public demo.
