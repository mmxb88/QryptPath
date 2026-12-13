<p align="center"><img src="docs/media/qryptpath-hero.svg" alt="QryptPath — cryptographic migration and assurance" width="1000"></p>

# QryptPath

**Map your cryptographic infrastructure. Plan your post-quantum transition.**  
**Cartographiez votre infrastructure cryptographique. Planifiez votre transition post-quantique.**

[Website EN](https://mmxb88.github.io/QryptPath/) · [Site FR](https://mmxb88.github.io/QryptPath/fr.html) · Aperçu Desktop [FR](https://mmxb88.github.io/QryptPath/desktop-apercu.html) / [EN](https://mmxb88.github.io/QryptPath/desktop-preview.html) · [Windows download / Téléchargement](#windows-desktop) · [Architecture](docs/PRODUCT-ARCHITECTURE.md) · [MIT](LICENSE)

## Français

**QryptPath transforme l'inventaire cryptographique en décisions de migration.** Identifiez les actifs à examiner, les dépendances critiques et les options de transition post-quantique, sans modifier automatiquement vos systèmes.

| Fonction | Bénéfice | Disponibilité |
|---|---|---|
| Inventaire CSV/JSON et analyse | Identifier les actifs prioritaires | Pilote Windows |
| Collecte de certificats | Examiner le magasin Windows en lecture seule | Pilote Windows |
| SQLCipher, DPAPI, sauvegarde | Protéger et restaurer les évaluations locales | Pilote Windows |
| Collecte périodique et reçus | Suivre les observations dans le temps | Candidat |
| Explorateur de dépendances | Repérer les impacts directs et en chaîne | Candidat source |
| TLS, SSH, ML-KEM et ML-DSA | Distinguer configuration, négociation et preuves manquantes | Candidat |
| PKI et révocations | Examiner la confiance et les CRL | Candidat |
| Comparaison AD CS signée | Identifier les changements entre exports hors ligne | Candidat |
| Chronologie et capacité des équipes | Estimer le chemin critique et les retards liés aux ressources | Candidat source |
| Scénarios PQC et CBOM | Comparer les hypothèses et documenter les décisions | Candidat |
| Planification avancée et audit | Étudier contraintes, récupération et traçabilité | Recherche distincte |

[Cartographie et qualifications documentées](docs/PRODUCT-CAPABILITIES.md).

## English

**QryptPath turns cryptographic inventory into migration decisions.** Identify assets requiring review, critical dependencies and post-quantum transition options without automatically changing your systems.

| Capability | User benefit | Availability |
|---|---|---|
| CSV/JSON inventory and assessment | Identify priority assets | Windows pilot |
| Certificate collection | Review the Windows store read-only | Windows pilot |
| SQLCipher, DPAPI and backup | Protect and restore local assessments | Windows pilot |
| Recurring collection and receipts | Track observations over time | Candidate |
| Dependency explorer | Trace direct dependencies and downstream impact | Source candidate |
| TLS, SSH, ML-KEM and ML-DSA | Distinguish configuration, negotiation and missing evidence | Candidate |
| PKI and revocation | Review trust and offline CRLs | Candidate |
| Signed AD CS comparison | Identify changes across offline exports | Candidate |
| Timeline and team capacity | Estimate critical path and resource-related delays | Source candidate |
| PQC scenarios and CBOM | Compare assumptions and document decisions | Candidate |
| Advanced planning and audit | Explore constraints, recovery and traceability | Separate research |

[Capability map and documented qualification](docs/PRODUCT-CAPABILITIES.md).

## Fonctionnement / Workflow

Inventaire → classification → dépendances → chronologie → scénarios → rapport.

Inventory → classification → dependencies → timeline → scenarios → report.

[Exemple de migration / Worked migration assessment](docs/FIRST-MIGRATION-ASSESSMENT.md) · [Détails des collecteurs et de la planification / Collection and planning details](docs/PRODUCT-CAPABILITIES.md#fonctionnement-concret--practical-workflow).

## Ingénierie avancée / Advanced engineering

Les profils de recherche distincts ont exercé la planification sous contraintes, l'interopérabilité ML-DSA entre OpenSSL et Java, le TLS mutuel hybride, la restauration SQLCipher et les cycles natifs du service Windows.

Separate research profiles exercise constraint-aware planning, OpenSSL/Java ML-DSA interoperability, hybrid mutual TLS, SQLCipher restoration and native Windows service lifecycles.

[Résultats et périmètres / Engineering evidence](docs/PRODUCT-ENGINEERING-EVIDENCE.md) — résultats de laboratoire, non inclus automatiquement dans les distributions / lab results, not automatically included in distributions.

## Services Professional & MSP — prévus / planned

- **Professional — 29 CAD/mois :** rapports gérés de l’organisation / organization-scoped managed reports.
- **MSP — 99 CAD/mois :** rapports gérés et supervision agrégée de parc, avec délégations limitées et révocables / managed reports and aggregate fleet supervision, with scoped revocable delegations.

Le laboratoire a exercé la connexion Keycloak OAuth/PKCE, la révocation des jetons et les contrôles d’accès multi-organisations. / The lab exercised Keycloak OAuth/PKCE, token revocation and organization-scoped access controls.

[Architecture et résultats des services / Service architecture and evidence](docs/PRODUCT-MSP-SERVICES.md). Accès commercial non ouvert / Commercial access not open.

## Windows Desktop

| Distribution | Availability / Disponibilité |
| --- | --- |
| Windows x64 evaluation pilot / Pilote Windows | **[Download ZIP / Télécharger](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip)** · [SHA-256](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt) · [Release notes](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) |
| New standalone x64 setup / Nouvel installateur autonome | Candidate, not downloadable / Candidat non téléchargeable · [Exact build / Assemblage exact](https://github.com/mmxb88/QryptPath/blob/763b1f2bf72584c9230032a5e6f3c613a6ab5c18/packaging/windows/desktop-setup-01/README.md) |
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
