# QryptPath

**Cartographier la cryptographie. Planifier la migration post-quantique.**
**Map cryptography. Plan the post-quantum transition.**

[Français](#français) · [English](#english) · [Fonctionnalités / Capability map](docs/QRYPTPATH-CAPABILITIES-REVIEW.md) · [Architecture](docs/QRYPTPATH-ARCHITECTURE-REVIEW.md) · [MIT](LICENSE)

> **Branche publique de revue / Public review branch.** Distincte de `main` et des distributions publiées. Distinct from `main` and published distributions.

## Français

QryptPath aide les équipes TI et les MSP à inventorier les mécanismes cryptographiques, à repérer les dépendances et à prioriser les migrations avant de modifier un système. L’évaluation hors ligne produit un rapport et, selon le parcours, une annexe **CBOM CycloneDX 1.6**. Une capacité déclarée, une observation vérifiée et une décision de migration ne sont jamais synonymes.

### Commencer avec un inventaire fictif

1. Suivre le [guide d’évaluation MSP](docs/release-candidate-01/README.fr.md) et ouvrir le [CSV de démonstration](examples/release-candidate-01/msp-fictional.csv).
2. Dans une copie de revue avec Python et Tk, lancer `python -m qryptpath.offline_planner` et analyser sous le périmètre `demo-only`.
3. Examiner les dépendances et les données inconnues, puis exporter un rapport FR ou EN dans un **nouveau fichier privé**.

**Planificateur Desktop.** Le Setup x64 autonome a été testé en laboratoire; cette branche partage [ses sources](packaging/windows/desktop-setup-01/README.md), pas un binaire prêt à distribuer. Le [pilote Windows publié](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) est un produit d’évaluation distinct.

**Offres prévues :** Professional **29 CAD/mois** et MSP **99 CAD/mois**. Le parcours WinForms–Keycloak–Stripe Test reste à qualifier comme un ensemble; aucune souscription réelle n’est proposée ici.

## English

QryptPath helps IT teams and MSPs identify cryptographic mechanisms, understand dependencies and prioritize post-quantum migration before changing a system. Offline assessments generate a report and, where applicable, a **CycloneDX 1.6 CBOM** annex. A declared capability, verified observation and migration decision are separate.

### Start with fictional data

1. Follow the [MSP evaluation guide](docs/release-candidate-01/README.en.md) and select the [demo CSV](examples/release-candidate-01/msp-fictional.csv).
2. From a review checkout with Python and Tk, run `python -m qryptpath.offline_planner` and analyze using `demo-only`.
3. Review dependencies and unknowns, then export a French or English report to a **new private file**.

**Desktop planner.** The standalone x64 setup was lab-tested; this branch shares [its source](packaging/windows/desktop-setup-01/README.md), not a distributable binary. The [published Windows pilot](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) is a separate evaluation build.

**Planned offers:** Professional **CAD 29/month**, MSP **CAD 99/month**. The complete WinForms–Keycloak–Stripe Test workflow still requires qualification; no live subscriptions are offered here.

## Evidence / Preuves

- [Qualification and limits](docs/release-candidate-01/QUALIFICATION.md) · [Source packet checksums](docs/release-candidate-01/SHA256SUMS.txt)
- [Native TLS evidence](docs/TLS-EVIDENCE-05.md) · [Offline certificate revocation](docs/PKI-EVIDENCE-02-CRL.md) · [Signed offline AD CS import](docs/ADCS-SIGNED-IMPORT-01.md) · [Migration priorities](docs/PQC-MIGRATION-01.md)
- Advanced lab scope / Périmètres de laboratoire : [TLS session comparison](docs/TLS-EVIDENCE-06.md) · [PKI revocation coverage](docs/PKI-EVIDENCE-03.md) · [AD CS signed continuity](docs/ADCS-EVIDENCE-02.md) · [Migration scenario comparison](docs/PQC-MIGRATION-SCENARIOS.md)
- [Version history](docs/QRYPTPATH-HISTORY-REVIEW.md) · [Security disclosure](SECURITY.md)

Founded by Maher Daoud-Brikci. Source code is under the [MIT License](LICENSE); dependency licenses and redistribution are assessed separately.

### Consolidation 03 · branche de revue / review branch

Les sources de revue ajoutent la [rotation vers une copie chiffrée, l’historique configurable et le suivi ciblé](docs/PRODUCT-CONSOLIDATION-03-CONTINUITE.md). Aucun remplacement automatique, aucun installateur admis. La reprise portable reste verrouillée et le suivi des actions est limité à la session.

The review sources add [key rotation to a separate encrypted copy, configurable history and targeted follow-up](docs/PRODUCT-CONSOLIDATION-03-CONTINUITE.md). No automatic replacement or approved installer. Portable recovery remains locked and action tracking is session-only.
