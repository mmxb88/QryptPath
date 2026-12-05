# QryptPath Alpha 13 — MSP evaluation / Évaluation MSP

**Founder / Fondateur: Maher Daoud-Brikci** · MIT · Experimental research, not production-certified.

## Purpose

QryptPath is an open-source research prototype for evidence-aware post-quantum migration planning. Alpha 13 is available as a [public experimental prerelease](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-alpha.13), distinct from the historical default branch.

Potential evaluators: managed service providers, security architects, cryptographic migration consultants and research teams. The present offer is a synthetic-data technical evaluation, not a production service or a compliance assessment.

## Browser demonstration / Démonstration en ligne

[Open the bilingual simulator](https://mmxb88.github.io/QryptPath/demo.html). It contains 20 fixed synthetic cases; no customer input, service credentials or live migration. The public HTTPS file matches the released HTML SHA-256. [Chrome qualification](https://github.com/mmxb88/QryptPath/actions/runs/47550477395) passed all 80 language/scenario/viewport combinations (1280×900 and 390×844), with no document overflow and no severe console errors apart from favicon filtering. This does not establish mobile-device compatibility, accessibility conformance or production security.

## Evaluation quickstart

Use a disposable Linux research environment, Python 3.12, and synthetic data only. Obtain the exact tagged source; do not run unknown scripts or install optional dependencies outside an isolated environment. The basic planning CLI uses the standard library.

```sh
git clone --branch v0.1.0-alpha.13 --single-branch https://github.com/mmxb88/QryptPath.git qryptpath-alpha13
cd qryptpath-alpha13
git rev-parse HEAD
python -m qryptpath examples/synthetic.json --horizon 60 180
python -m unittest discover -s tests -p test_core.py -v
```

Expected source commit: `36f7b7db32b2d5258938fa3e786370cec7f73157`. The horizon is an illustrative interval in months, not a forecast. The CLI demonstration is planning-only. Optional SQLCipher, PDF, TLS and isolated-service experiments have additional prerequisites; consult their documentation before attempting them.

## Evaluation questions

1. Can the supplied inventory represent the relevant cryptographic dependencies?
2. Are unknown algorithms and unverified evidence clearly distinguished from verified security properties?
3. Does the dependency-constrained plan help an evaluator identify migration blockers?
4. Are the output, assumptions and limitations understandable to an MSP analyst?
5. Can a second evaluator reproduce the result on the exact tagged source?

Use fictional cases only. Do not upload customer inventories, keys, credentials, hostnames or confidential reports.

## Public technical evidence

- [Alpha 13 qualification notes](https://github.com/mmxb88/QryptPath/blob/v0.1.0-alpha.13/docs/ALPHA13-VALIDATION.md)
- [R5.54 Linux regression](https://github.com/mmxb88/QryptPath/actions/runs/47548025894): 584 passed, 14 excluded on the parent commit.
- [Exact release preflight](https://github.com/mmxb88/QryptPath/actions/runs/47548943803): 23 targeted tests passed; archive and metadata checks.
- [R5.53 paired benchmark](https://github.com/mmxb88/QryptPath/actions/runs/47547793997): 900 synthetic audited operations across reference and candidate; median write latency decreased 8.75%, CPU time 6.50%. No production throughput claim.

## Independent guidance and scope

The following publications provide context for inventory and planning; they do not endorse QryptPath or establish its compliance:

- [NIST NCCoE Migration to Post-Quantum Cryptography](https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc)
- [Canadian Centre for Cyber Security: Preparing your organization for the quantum threat to cryptography](https://www.cyber.gc.ca/en/guidance/preparing-your-organization-quantum-threat-cryptography-itsap00017)
- [Canadian government migration roadmap](https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001) (government-specific scope).

QryptPath does not establish regulatory compliance, production cryptographic safety, complete discovery coverage or permanent anti-rollback. The external witness is a contract with a test-only backend; no qualified hardware or remote authority. Linux isolation evidence does not qualify Windows or macOS.

## Feedback / Retours

For non-sensitive feedback, use the [public issue tracker](https://github.com/mmxb88/QryptPath/issues). Include the release tag, Python version, OS, synthetic input and expected versus observed behavior. Report vulnerabilities privately to the maintainer.

Pour les MSP francophones : l'objectif est d'évaluer les fonctions de planification et les preuves expérimentales sur des données fictives. Aucun audit client réel, déploiement, certification, SLA ou contrat commercial n'est fourni par cette version. Les services d'accompagnement et de formation constituent des pistes futures, non des offres déjà disponibles.

QryptPath is MIT-licensed software. Any future paid support or consulting would be a separate service, not a restriction on the MIT license.
