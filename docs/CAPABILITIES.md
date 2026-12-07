# Technical capability map and engineering evidence

This document separates published software from experimental source and qualified laboratory profiles. It is not an independent security audit or an end-to-end product certification.

## Capability map

| Area | Implementation and documented scope |
| --- | --- |
| Inventory and evidence | [SSH](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R1-SSH.md), [TLS](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R1-TLS.md), [AD CS](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R1-ADCS.md), [unified graph](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R2-UNIFIED.md); reported, missing, unexpected and divergent observations remain distinguishable. |
| Migration optimization | [Scheduling portfolio](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R3-SCALABLE-PORTFOLIO.md), [policy and alternatives](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R3-SCALE-POLICY.md), [compatibility search](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R3-SCALE-SEARCH.md); bounded heuristic search is not proof of infeasibility or optimality. |
| Recovery-aware planning | [Recovery admission](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R3-SCALE-RECOVERY.md), [rollback compatibility](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R3-SCALE-ROLLBACK-COMPATIBILITY.md), [discrete failure coverage](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/R3-SCALE-COVERAGE.md); models and supplied claims, not actual infrastructure restoration. |
| Interoperability | [ML-DSA-65 OpenSSL/JCA](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/ALPHA15-INDEPENDENT-MLDSA-VALIDATION.md), [hybrid mutual TLS OpenSSL/BCJSSE](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/ALPHA15-MUTUAL-TLS-VALIDATION.md); controlled synthetic PKI, no production certification. |
| Protected state | [Encrypted backup and PQ authority](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/ALPHA15-PQC-ENCRYPTED-ROUNDTRIP-VALIDATION.md), [freshness scope](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/ALPHA18-FRESHNESS-SCOPE.md); independently protected state required. |
| Service and audit | [Native service qualification](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/evidence/msp-v8-alpha5.5-verified-stage-scm-2026-12-07.md), [audit continuity](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/evidence/msp-v8-alpha4.29-third-audit-activation-2026-12-06.md), [detached checkpoint exchange](https://github.com/mmxb88/QryptPath/blob/6d92c0d4533be6937edc3f431cb27489ca0b79a3/docs/evidence/msp-v8-alpha4.22-witness-exchange-2026-12-06.md); service candidate is not a distributed product. |

## Research methodology

[Research protocol](RESEARCH.md). The confidentiality margin is C + M − Q, where C is the supplied confidentiality lifetime, M is the migration completion estimate and Q is a hypothetical quantum-capability horizon. A positive margin flags timing exposure, not a probability of compromise. Signature lifetimes require a separate model. Evidence and approved alternatives are supplied inputs, not authenticated by the planning solver.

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

The published desktop pilot supports local inventory assessment, revision comparison, reporting and encrypted workspace evaluation. The release records native SQLCipher, DPAPI, backup/restore, locking and read-only certificate collection; the source guide also describes separate source-only features. The dependency-only completion estimate is not a resource-constrained schedule, and assessment order is not automatic remediation. [Release scope](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) · [Source workflow guide](https://github.com/mmxb88/QryptPath/blob/v0.1.0-msp-pilot.1-win-lts/docs/MSP-PILOT-QUICKSTART.md).

[Native admission: 61 tests](https://github.com/mmxb88/QryptPath/actions/runs/47605084849) · [Frozen executable: 61 tests](https://github.com/mmxb88/QryptPath/actions/runs/47605889930) · [Archive preflight](https://github.com/mmxb88/QryptPath/actions/runs/47605972980) · [Wheel provenance](https://github.com/mmxb88/QryptPath/actions/runs/47606149752). These are separate campaigns, not additional unique test counts.

## Security model and limits

| Layer | Established scope | Remaining boundary |
| --- | --- | --- |
| Desktop pilot | Single-operator local encrypted workspace and recovery | Unsigned; plaintext exports; DPAPI-only keys may be lost with account or machine |
| Windows service candidate | Hosted Windows SCM, dedicated identity, transactional registration/removal and audit continuity | No ordinary-machine autonomous installation, signing, redistribution clearance or customer data |
| Alpha 18 | Experimental PQC and checkpoint profiles | Simulated TPM; same-UID adapter is not independent isolation; full simulator/authority rollback possible |

No independent security audit, production certification, physical TPM qualification, real power-loss guarantee, malicious-host resistance or authorization to use customer data. Interrupted Alpha 18 application CAS/SQLCipher mutations are not automatically recovered. See [SECURITY.md](../SECURITY.md).



## Source orientation

- Historical main branch: minimal portable assessment core.
- Published research: [Alpha 18](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.18).
- Published desktop: [Windows MSP Pilot](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts).
- Advanced experimental development: [pinned candidate tree](https://github.com/mmxb88/QryptPath/tree/6d92c0d4533be6937edc3f431cb27489ca0b79a3).

No new tests were executed to prepare this documentation. Qualification is attributed to the original runs and their scope, not to this documentation commit.
