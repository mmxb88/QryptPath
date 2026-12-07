<p align="center"><img src="docs/media/qryptpath-hero.svg" alt="QryptPath — Cryptographic migration and assurance" width="1100"></p>

<h3 align="center">Know your cryptographic exposure. Plan the transition. Preserve evidence.</h3>

<p align="center"><a href="https://mmxb88.github.io/QryptPath/">Website</a> · <a href="https://mmxb88.github.io/QryptPath/fr.html">Français</a> · <a href="https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts">Windows release</a> · <a href="#engineering-evidence">Engineering evidence</a> · <a href="LICENSE">MIT</a></p>

QryptPath is an open-source cryptographic migration and assurance project for managed service providers (MSPs), infrastructure teams and security engineers. It combines local assessment of cryptographic inventories with research into protected state, authenticated audit and post-quantum interoperability.

**Available today:** an unsigned Windows x64 desktop evaluation pilot and Alpha 18 research source. **In development:** the Windows service candidate, qualified through Alpha 5.5 in a hosted native laboratory. All distributions and laboratory profiles are experimental; use fictional data only.

## Product

<img src="docs/media/migration-workflow.svg" width="1100" alt="Conceptual assessment flow: inventory, classify, plan and report.">

| Capability | Operational value |
| --- | --- |
| Cryptographic inventory | Import CSV/JSON; distinguish key establishment, signatures and symmetric algorithms; retain uncertainty. |
| Migration assessment | Identify dependency bottlenecks, criticality and confidentiality scenarios; produce a critical-path lower bound. |
| Local assessment reports | HTML/JSON output and workspace revision comparison. |
| Encrypted workspace | SQLCipher, DPAPI, local locking, encrypted backup and restore in the published Windows pilot. |
| Read-only certificate collection | Authorized Windows stores, aggregate algorithm observations without private keys. |

QryptPath does not automatically replace cryptography, certify algorithms or infer PQC readiness from a TLS handshake. Timing horizons are assumptions; the critical path is not a resource-constrained project schedule.

## Download

| Distribution | Status | Access |
| --- | --- | --- |
| Windows MSP Pilot 0.1.0-pilot.1 | Published portable desktop preview · 15.3 MB | [Download ZIP](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip) · [SHA-256](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) |
| Alpha 18 research | Published source archive | [Download source](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.18/qryptpath-0.1.0-alpha.18.tar.gz) · [SHA-256](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-alpha.18/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.18) |
| Windows service Alpha 5.5 | Native laboratory candidate; no downloadable service binary | [Qualification](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/evidence/msp-v8-alpha5.5-verified-stage-scm-2026-12-07.md) · [Candidate source](https://github.com/mmxb88/QryptPath/tree/6d92c0d4533be6937edc3f431cb27489ca0b79a3) |

Windows pilot: verify the archive against its manifest, extract the full directory and run `QryptPath.exe`. Windows x64 and Microsoft Visual C++ v14 x64 runtime required. No separate Python installation. Unsigned binary; do not bypass OS protections. Keep data and keys outside the application folder. Windows 10 clean-install qualification is not established.

[Source-based pilot guide](https://github.com/mmxb88/QryptPath/blob/v0.1.0-msp-pilot.1-win-lts/docs/MSP-PILOT-QUICKSTART.md) (includes source-only features that are not necessarily in the executable).

## Engineering evidence

### Windows service — native execution, not a browser simulation

Alpha 5.5 qualified a newly compiled, 72-file package on hosted Windows NTFS. Eight wheel digests were locked; six staging tests passed. The actual Windows Service Control Manager ran two service cycles, with 24 authenticated RPC audit events, two cross-tenant denials, zero unresolved intents and the saved revision preserved after restart. Two registration interruptions and one removal interruption recovered; the final receipt was verified and cleanup succeeded.

[Alpha 5.5 actual execution journal](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/evidence/msp-v8-alpha5.5-verified-stage-scm-2026-12-07.md) · [GitHub Actions](https://github.com/mmxb88/QryptPath/actions/runs/47767982341) · [Transactional registration/removal](https://github.com/mmxb88/QryptPath/actions/runs/47753586685).

This is a native laboratory result, not a released service or general-purpose installer. The workflow retained evidence only, not binaries. Operational keys are ACL-protected raw files in this service profile; DPAPI protects the installation recovery key.

### Authenticated audit history

Alpha 4.29 verified 100,102 cumulative events across three audit generations, including two durable appends in the third generation. Fifteen native tests passed and three abrupt third-generation process exits recovered. The historical fixture contains bulk-authenticated synthetic events, not 100,000 live RPC calls. Fourth-and-later activation and physical power-loss behavior are unqualified.

[Audit generation journal](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/evidence/msp-v8-alpha4.29-third-audit-activation-2026-12-06.md) · [Native run](https://github.com/mmxb88/QryptPath/actions/runs/47750099010) · [Detached witness exchange](https://github.com/mmxb88/QryptPath/actions/runs/47738356885).

### Post-quantum and state-integrity research

Alpha 18 records 1,684 successful executions of 1,698 scheduled (14 expected skips, zero failures/errors, eight successful jobs). Counts include repeated platform/profile executions, not distinct tests. Research includes hybrid mutual TLS profiles, ML-DSA-65 challenges, persistent SQLite checkpoints, simulated TPM NV and SQLCipher integration.

[Global qualification](https://github.com/mmxb88/QryptPath/actions/runs/47595726144) · [Exact report](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.18/docs/ALPHA18-GLOBAL-QUALIFICATION.md) · [Freshness scope](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.18/docs/ALPHA18-FRESHNESS-SCOPE.md).

### Published desktop binary

[Native admission: 61 tests](https://github.com/mmxb88/QryptPath/actions/runs/47605084849) · [Frozen executable: 61 tests](https://github.com/mmxb88/QryptPath/actions/runs/47605889930) · [Archive preflight](https://github.com/mmxb88/QryptPath/actions/runs/47605972980) · [Wheel provenance](https://github.com/mmxb88/QryptPath/actions/runs/47606149752). These are separate campaigns, not additional unique test counts.

## Security model and limits

| Layer | Established scope | Remaining boundary |
| --- | --- | --- |
| Desktop pilot | Single-operator local encrypted workspace and recovery | Unsigned; plaintext exports; DPAPI-only keys may be lost with account or machine |
| Windows service candidate | Hosted Windows SCM, dedicated identity, transactional registration/removal and audit continuity | No ordinary-machine autonomous installation, signing, redistribution clearance or customer data |
| Alpha 18 | Experimental PQC and checkpoint profiles | Simulated TPM; same-UID adapter is not independent isolation; full simulator/authority rollback possible |

No independent security audit, production certification, physical TPM qualification, real power-loss guarantee, malicious-host resistance or authorization to use customer data. Interrupted Alpha 18 application CAS/SQLCipher mutations are not automatically recovered. See [SECURITY.md](SECURITY.md).

## Repository orientation

The default branch preserves the historical portable Python 3.10+ baseline; advanced work is available through the published archives and pinned candidate source. The baseline can be reproduced with `python -m unittest discover -s tests -v`. [Research methodology](docs/RESEARCH.md) · [Roadmap](docs/ROADMAP.md) · [All releases](https://github.com/mmxb88/QryptPath/releases).

## Français

QryptPath aide les équipes TI et les MSP à inventorier les usages cryptographiques, examiner les priorités de migration et conserver les preuves d’évaluation. Le pilote Windows est téléchargeable; le service Windows Alpha 5.5 est un candidat de laboratoire testé sur le véritable SCM, non une version distribuée. [Site français](https://mmxb88.github.io/QryptPath/fr.html) · [Pilote Windows](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts).

## Authorship & citation

Founded and authored by **Maher Daoud-Brikci**. Copyright © 2026 Maher Daoud-Brikci. Authored source under [MIT](LICENSE); third-party components retain their respective licenses. [CITATION.cff](CITATION.cff) · [AUTHORS.md](AUTHORS.md) · [CodeMeta](codemeta.json) · [Archival preparation](docs/ARCHIVAL.md). No DOI asserted without verification.
