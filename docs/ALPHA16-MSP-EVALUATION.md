# QryptPath Alpha 16 — MSP evaluation candidate / Candidat d'évaluation MSP

Founder / Fondateur: Maher Daoud-Brikci · MIT · Experimental research only.

This evaluation is for synthetic data in disposable laboratory environments.
Alpha 15 remains the published prerelease until Alpha 16 qualification and
release gates have completed. This document is not an offer of production
service, certification, independent audit, SLA or commercial deployment.

## Evidence for evaluators / Preuves pour les évaluateurs

| Evaluation objective | Evidence | Limitation |
|---|---|---|
| Portable migration planning | [Alpha 15 consolidated results](https://github.com/mmxb88/QryptPath/actions/runs/47575813602) | Native Linux security profiles do not qualify Windows/macOS |
| TPM identity and credential challenge | [R8.3](https://github.com/mmxb88/QryptPath/actions/runs/47579752455) | Synthetic CA and SWTPM; no physical origin proof |
| Fresh signed PCR evidence | [R8.4](https://github.com/mmxb88/QryptPath/actions/runs/47582164065) | Synthetic baseline; no measured boot provenance or runtime admission |
| NV authorization and interruption | [R8.5](https://github.com/mmxb88/QryptPath/actions/runs/47582730846) | Trusted host and secrets; no power loss or full-state rollback resistance |
| Native TPM performance | [R8.6b](https://github.com/mmxb88/QryptPath/actions/runs/47583218896) | 32 paired samples per operation; simulator, not production |
| PQ TLS, CRL, SQLCipher restore | [R8.7](https://github.com/mmxb88/QryptPath/actions/runs/47583898648) | NV anchors CRL registry, not every application transaction |

R8.6b read median 10.865 -> 2.095 ms; CAS median 36.794 -> 6.547 ms.
These are isolated SWTPM measurements, not hardware or deployment SLA.
R8.7 restored database bytes identically, with eight exact external
state transitions; interrupted CRL rotation denied subsequent mutation.

## Proposed evaluation protocol / Protocole proposé

Use the exact candidate commit and existing synthetic examples. Begin with
the standard-library planning CLI and the published fictional browser
demo. No access to customer systems or confidential material. For the
optional native tests, reproduce the documented isolated Linux laboratory,
without hardware device passthrough. Verify hashes and inspect workflows
before execution. Do not copy real TPM secrets or install trust roots.

Record evaluator, consent to publish non-sensitive findings, date, exact
commit, OS, toolchain, test identifiers, expected result, observed result,
and limitations. Use PASS, FAIL, NOT RUN, or NOT APPLICABLE; no inferred
pass for missing evidence.

| Review item | Acceptance for synthetic evaluation |
|---|---|
| Inventory | Known and unknown evidence distinguished |
| Planning | Constraints and dependencies visible |
| Reproducibility | Exact source and test evidence available |
| Authentication | Incorrect credential and signature rejected |
| Revocation | Revoked or stale registry state rejected |
| Interrupted transaction | Fail closed; no silent recovery |
| Backup | Byte-identical synthetic restored database |
| Documentation | Limitations visible before evaluation |

Any unexpected mutation, fallback, secret disclosure or missing evidence
blocks the affected profile. The evaluator must not treat a pass as
certification or permission to run against customers.

## Gates not satisfied / Conditions non satisfaites

Physical TPM/manufacturer chain and revocation, trustworthy measured boot
baseline, relay resistance, power-loss testing, fully privileged host
resistance, independent security assessment, operational recovery and
production authorization remain outside demonstrated scope. The full
simulator-state rollback negative control previously accepted stale
state. TPM quote and NV profiles are separate; a quote does not authorize
runtime. No actual MSP evaluation or customer endorsement has occurred.

## Feedback / Retours

Public issue tracker: https://github.com/mmxb88/QryptPath/issues
Submit only fictional inputs and non-sensitive reproduction details.
Report vulnerabilities privately. The MIT license remains unchanged.
Possible future paid training/support is a separate service, not a
restriction on the software license.

Pour les MSP francophones : évaluer la planification de migration
postquantique et la reproductibilité des preuves expérimentales avec
des données fictives. Ne pas présenter ce candidat comme une solution
certifiée, un audit de conformité ou une protection matérielle qualifiée.
Aucun déploiement client ni engagement commercial n'est autorisé par
ce protocole.
