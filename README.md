<p align="center"><img src="docs/media/qryptpath-hero.svg" alt="QryptPath — cryptographic migration planning" width="1000"></p>

# QryptPath

**Analyze. Understand. Plan.**  
**Analyser. Comprendre. Planifier.**

Prepare your post-quantum transition with evidence, not assumptions.  
Préparez votre transition post-quantique à partir de preuves, pas de suppositions.

[Website EN](https://mmxb88.github.io/QryptPath/) · [Site FR](https://mmxb88.github.io/QryptPath/fr.html) · [Desktop preview EN](https://mmxb88.github.io/QryptPath/desktop-preview.html) · [Aperçu Desktop FR](https://mmxb88.github.io/QryptPath/desktop-apercu.html)

## Français

QryptPath aide les équipes TI, sécurité et MSP à savoir **quoi migrer, pourquoi et dans quel ordre**, sans modifier automatiquement leurs systèmes.

| Étape | Votre objectif |
| --- | --- |
| 1. Analyser | Identifier les certificats et actifs cryptographiques dans le périmètre autorisé. |
| 2. Comprendre | Repérer les priorités, les dépendances et les preuves manquantes. |
| 3. Planifier | Préparer une transition et partager un rapport exploitable. |

**Commencer sans installer :** [voir les écrans et rapports](https://mmxb88.github.io/QryptPath/desktop-apercu.html) ou [suivre un exemple fictif](docs/FIRST-MIGRATION-ASSESSMENT.md).

## English

QryptPath helps IT, security and MSP teams decide **what to migrate, why and in what order**, without automatically changing their systems.

| Step | Your goal |
| --- | --- |
| 1. Analyze | Identify certificates and cryptographic assets within the authorized scope. |
| 2. Understand | Find priorities, dependencies and missing evidence. |
| 3. Plan | Prepare a transition and share an actionable report. |

**Start without installing:** [see screens and reports](https://mmxb88.github.io/QryptPath/desktop-preview.html) or [follow a fictional example](docs/FIRST-MIGRATION-ASSESSMENT.md).

## Windows Desktop

**Derniers résultats de laboratoire — 15 décembre 2026 / Latest lab results — December 15, 2026.** Le candidat Windows interne a reproduit le Setup exact, installé 2 746 fichiers conformes, chargé SQLCipher 4.21.0 (OpenSSL 3.5.10), ouvert le Desktop et généré deux rapports PDF FR/EN depuis le produit installé, vérifiés par un lecteur indépendant. / The internal Windows candidate reproduced the exact installer, verified 2,746 installed files, loaded SQLCipher 4.21.0 (OpenSSL 3.5.10), opened the Desktop and generated two FR/EN PDF reports from the installed product, checked with an independent reader.

**Accès professionnel / Professional access:** registre des droits testé séparément en HTTPS avec des abonnements fictifs ; connexion intégrée, droits Pro/MSP et admission de distribution encore ouverts. / Entitlement registry tested separately over HTTPS with fictional subscriptions; integrated login, Pro/MSP entitlements and distribution clearance remain open. No new binary or paid subscription is available. / Aucun nouveau binaire ni abonnement payant disponible. [État et limites / Status and boundaries](docs/PRODUCT-REVIEW-STATUS.md).

**[Pilote Windows x64 / Windows x64 evaluation pilot](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts)** · [Guide FR/EN](docs/WINDOWS-PILOT-EVALUATION.md)

- Available pilot / Pilote disponible: local CSV/JSON inventory, dependency assessment, read-only Windows certificate collection, revision comparison, reports and encrypted workspaces.
- Evaluation only / Évaluation uniquement: unsigned, fictional data, authorized test machine. Do not bypass system security controls.
- New Desktop / Nouveau Desktop: advanced workflows remain in separate review candidates. RC02 is not available for download. [Distribution status / État de distribution](docs/PRODUCT-REVIEW-STATUS.md).

## Plans / Offres prévues

| Plan | Planned monthly price / Prix mensuel prévu | Purpose / Objectif |
| --- | --- | --- |
| Professional | 29 CAD | Organization reports / Rapports d’organisation |
| MSP | 99 CAD | Managed reports and fleet supervision / Rapports et supervision de parc |

Commercial access is not open yet. / L'accès commercial n'est pas encore ouvert.

[Express interest / Manifester votre intérêt](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml) — public form, no customer data or personal contact details / formulaire public, sans données client ni coordonnées personnelles.

## Documentation & evidence / Documentation et preuves

- [Review 04 / Revue 04](https://github.com/mmxb88/QryptPath/actions/runs/49202695550): tested Windows index rotation without replacing the active database and reopened an encrypted action plan. / Rotation de l’index sans remplacement de la base active et réouverture d’un plan chiffré, vérifiées sous Windows.
- [Review 05 / Revue 05](https://github.com/mmxb88/QryptPath/actions/runs/49205362166): the assembled Desktop opened and closed outside the checkout on hosted Windows; local workspace, scan and confirmed HTML/PDF export exercised. / Démarrage et fermeture hors dépôt sur Windows hébergé ; espace local, analyse et export HTML/PDF confirmé exercés.


<details>
<summary>Technical details / Détails techniques</summary>

- [Capabilities and availability / Fonctionnalités et disponibilité](docs/PRODUCT-CAPABILITIES.md)
- [Architecture](docs/PRODUCT-ARCHITECTURE.md) · [CLI quickstart](docs/QUICKSTART-CLI.md) · [MSP evaluation](docs/MSP-EVALUATION-PATH.md)
- [Engineering evidence / Preuves techniques](docs/PRODUCT-ENGINEERING-EVIDENCE.md)
- [Integrated candidate: private PDF and portable lab recovery / Candidat intégré : PDF privé et reprise portable en laboratoire](https://github.com/mmxb88/QryptPath/blob/967abe8025d0d3590a97428fafb19db14c319dc0/docs/PRODUCT-CONSOLIDATION-02.md)
- [Windows candidate: encrypted history from 2 to 24 summaries / Candidat Windows : historique chiffré de 2 à 24 bilans](https://github.com/mmxb88/QryptPath/blob/174d233d87adba3914be8ed7cd30cbfd379f8fcd/docs/PRODUCT-CONSOLIDATION-03-CONTINUITE.md) (lab / laboratoire; not in the published pilot / non inclus dans le pilote publié).
- [Professional and MSP services](docs/PRODUCT-MSP-SERVICES.md)
- [TLS / ML-KEM / ML-DSA](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/TLS-EVIDENCE-06.md) · [PKI](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/PKI-EVIDENCE-03.md) · [AD CS](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/ADCS-EVIDENCE-02.md) · [PQC scenarios](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/PQC-MIGRATION-SCENARIOS.md)
- Product quality lab / Qualité produit en laboratoire: [02](https://github.com/mmxb88/QryptPath/blob/5acf0798dadf9936f7dfcc86dff58f47e5cb566f/docs/PRODUCT-QUALITY-02.md), [03](https://github.com/mmxb88/QryptPath/blob/3422853a46e90182d8d969b269152519ad2a2637/docs/PRODUCT-QUALITY-03.md), [04](https://github.com/mmxb88/QryptPath/blob/01533b3e2973c150a054829958004d516151fb30/docs/PRODUCT-QUALITY-04.md), [05](https://github.com/mmxb88/QryptPath/blob/7833472a552503239c721699653e3cec6064729d/docs/PRODUCT-QUALITY-05.md)
- [Review source](https://github.com/mmxb88/QryptPath/tree/review/ub-qryptpath-tls-evidence-03) · [Releases](https://github.com/mmxb88/QryptPath/releases) · [Security / Sécurité](SECURITY.md)

Lab evidence is not production certification or proof that the pilot includes every candidate feature. / Les preuves de laboratoire ne constituent ni une certification de production ni une qualification de toutes les fonctions dans le pilote.

</details>

Founded by **Maher Daoud-Brikci**. [MIT source license](LICENSE); third-party components have separate redistribution conditions.
