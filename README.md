<p align="center"><img src="docs/media/qryptpath-hero.svg" alt="QryptPath — cryptographic migration and assurance" width="1000"></p>

# QryptPath

**Map your cryptographic infrastructure. Plan your post-quantum transition.**  
**Cartographiez votre infrastructure cryptographique. Planifiez votre transition post-quantique.**

[Website EN](https://mmxb88.github.io/QryptPath/) · [Site FR](https://mmxb88.github.io/QryptPath/fr.html) · [Windows download / Téléchargement](#windows-desktop) · [Architecture](docs/PRODUCT-ARCHITECTURE.md) · [MIT](LICENSE)

## English

QryptPath is an open-source decision-support platform for IT security teams, infrastructure architects and managed service providers (MSPs). Connect cryptographic inventory, dependency assessment and migration planning to build an evidence-led transition strategy.

| Capability | What it brings to your assessment |
| --- | --- |
| Cryptographic inventory | Organize assets, cryptographic roles, algorithms and evidence from Windows/Linux source profiles. |
| TLS and SSH | Separate declared capabilities, configuration and negotiated observations; retain provenance and uncertainty. |
| PKI | Review certificate chains, signatures, expiration and revocation evidence, including intermediate certificates in the candidate engine. |
| Active Directory Certificate Services | Import and compare signed offline AD CS exports. |
| Post-quantum readiness | Distinguish hybrid ML-KEM exchange, ML-DSA handshake authentication and certificate signatures. |
| Migration planning | Explore dependencies, priorities, compatibility, deadlines, costs and alternative scenarios. |
| Reporting | Bilingual reports and CycloneDX 1.6 CBOM annexes in supported workflows. |
| Protected workspaces | Local encrypted storage, backup and recovery; DPAPI in qualified Windows profiles. |
| MSP assessments | Structure client portfolios and compare revisions; advanced organizational services are in review. |

The table spans the published pilot, candidate and research/source profiles. See the [capability map](docs/PRODUCT-CAPABILITIES.md) and [availability matrix](docs/PRODUCT-REVIEW-STATUS.md) for exact scope.

## Français

QryptPath est une plateforme open source d'aide à la décision destinée aux équipes TI, architectes d'infrastructure, spécialistes de la sécurité et prestataires MSP. Elle relie l'inventaire cryptographique à l'analyse des dépendances et à la planification des migrations.

| Fonctionnalité | Valeur pour votre organisation |
| --- | --- |
| Inventaire cryptographique | Structurer les actifs, mécanismes, algorithmes et preuves dans les profils source Windows/Linux. |
| TLS et SSH | Distinguer les capacités déclarées, la configuration et les observations de négociation. |
| PKI | Examiner chaînes, signatures, échéances et révocations, dont les intermédiaires dans le moteur candidat. |
| AD CS | Importer et comparer des exports signés hors ligne. |
| Transition post-quantique | Distinguer échange hybride ML-KEM, authentification ML-DSA et signatures des certificats. |
| Planification | Comparer dépendances, priorités, compatibilité, échéances, coûts et scénarios de migration. |
| Rapports | Rapports bilingues et annexes CBOM CycloneDX 1.6 selon le parcours. |
| Protection locale | Espaces chiffrés, sauvegarde, restauration et DPAPI dans les profils Windows qualifiés. |
| MSP | Structurer les évaluations des clients et comparer les révisions; services avancés d'organisation en revue. |

Cette cartographie réunit le pilote publié, le candidat et les profils source/de recherche. Consultez les [fonctionnalités](docs/PRODUCT-CAPABILITIES.md) et [périmètres de disponibilité](docs/PRODUCT-REVIEW-STATUS.md).

## Windows Desktop

| Distribution | Availability / Disponibilité |
| --- | --- |
| Windows x64 evaluation pilot / Pilote Windows | **[Download ZIP / Télécharger](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip)** · [SHA-256](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) |
| New standalone x64 setup / Nouvel installateur autonome | Candidate in final qualification / Candidat en qualification finale · [Status / État](docs/PRODUCT-REVIEW-STATUS.md) |
| Portable source / Source portable | [CLI quickstart](docs/QUICKSTART-CLI.md) · [MSP evaluation guide](docs/MSP-EVALUATION-PATH.md) |

The published pilot provides local inventory, dependency assessment, revision comparison and reporting. It is unsigned and intended for evaluation with fictional data; do not bypass security controls. The new Tk desktop installer is distinct and is not yet downloadable. See the [Windows guide](docs/WINDOWS-PILOT-EVALUATION.md).

Le pilote publié permet l'inventaire local, l'analyse des dépendances, la comparaison des révisions et les rapports. Non signé, il est destiné à une évaluation avec des données fictives, sans contourner les protections Windows. Le nouvel installateur Desktop Tk est distinct et n'est pas encore téléchargeable. Consultez le [guide Windows](docs/WINDOWS-PILOT-EVALUATION.md).

## Technology / Technologie

| Observed in the review engine / Observé dans le moteur de revue | Evidence / Preuves |
| --- | --- |
| TLS 1.3 hybrid X25519MLKEM768; ML-DSA-44 and ML-DSA-65 handshake signatures observed in Debian/OpenSSL loopback | [TLS evidence](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/TLS-EVIDENCE-06.md) · [ML-DSA-44](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/TLS-EVIDENCE-05.md) |
| Leaf and intermediate CRL coverage; incomplete coverage stays unknown | [PKI revocation](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/PKI-EVIDENCE-03.md) |
| Signed AD CS export comparison | [AD CS evidence](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/ADCS-EVIDENCE-02.md) |
| Migration scenario comparison without invented costs | [PQC scenarios](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/PQC-MIGRATION-SCENARIOS.md) |

These are bounded research/candidate results, not blanket certification of the distributed product or a fully post-quantum trust chain. QryptPath does not automatically modify infrastructure.

## Plans / Offres prévues

| Plan | Planned price / Prix prévu | Intended audience / Public cible |
| --- | --- | --- |
| Professional | CAD 29/month · 29 CAD/mois | IT and security teams / Équipes TI et sécurité |
| MSP | CAD 99/month · 99 CAD/mois | Managed service providers / Prestataires informatiques |

Commercial access is not yet open; the integrated entitlement workflow requires qualification. / L'accès commercial n'est pas encore ouvert; le parcours intégré des droits reste à qualifier.

[Express interest / Manifester votre intérêt](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml) · Public form: no customer data or personal contact details / Formulaire public : aucune donnée client ni coordonnée personnelle.

## Documentation

[Architecture](docs/PRODUCT-ARCHITECTURE.md) · [Capabilities / Fonctionnalités](docs/PRODUCT-CAPABILITIES.md) · [Versions and scope / Périmètres](docs/PRODUCT-REVIEW-STATUS.md) · [Review source](https://github.com/mmxb88/QryptPath/tree/review/ub-qryptpath-tls-evidence-03) · [Security / Sécurité](SECURITY.md) · [Releases](https://github.com/mmxb88/QryptPath/releases)

Founded by **Maher Daoud-Brikci**. Source under the [MIT License](LICENSE). Third-party components have separate redistribution conditions.
