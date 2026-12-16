<p align="center"><img src="docs/media/qryptpath-hero.svg" alt="QryptPath — cryptographic migration planning" width="1000"></p>

# QryptPath Desktop

**Prepare your post-quantum migration.**  
**Préparez votre migration post-quantique.**

Identify cryptographic assets, understand their dependencies and prioritize migration work.  
Identifiez les actifs cryptographiques, comprenez leurs dépendances et priorisez les migrations.

[**Explore the software**](https://mmxb88.github.io/QryptPath/desktop-preview.html) · [**Découvrir le logiciel**](https://mmxb88.github.io/QryptPath/desktop-apercu.html) · [Website EN](https://mmxb88.github.io/QryptPath/) · [Site FR](https://mmxb88.github.io/QryptPath/fr.html)

**Windows evaluation pilot available · New Desktop in qualification**  
**Pilote Windows disponible pour évaluation · Nouveau Desktop en qualification**

---

## From inventory to migration plan / De l’inventaire au plan de migration

For IT, security and managed service providers (MSPs). QryptPath helps teams decide **what to migrate, why and in what order**, without automatically changing their systems.

Pour les équipes TI, sécurité et prestataires de services gérés (MSP). QryptPath aide à décider **quoi migrer, pourquoi et dans quel ordre**, sans modifier automatiquement les systèmes.

| 01 · Analyze / Analyser | 02 · Understand / Comprendre | 03 · Plan / Planifier |
| --- | --- | --- |
| Identify certificates and cryptographic assets in an authorized scope. | Find dependencies, priorities and missing evidence. | Prepare a migration plan and share actionable reports. |
| Identifier les certificats et actifs cryptographiques dans un périmètre autorisé. | Repérer les dépendances, les priorités et les preuves manquantes. | Préparer un plan de migration et partager des rapports exploitables. |

<p align="center"><a href="https://mmxb88.github.io/QryptPath/desktop-preview.html"><img src="https://raw.githubusercontent.com/mmxb88/QryptPath/gh-pages/desktop-preview/dashboard.jpg" alt="QryptPath Desktop dashboard, historical Windows review candidate with fictional data" width="900"></a></p>

*Actual Windows screenshot from the historical review candidate (fictional data), not the downloadable pilot. / Capture Windows authentique du candidat historique (données fictives), distinct du pilote téléchargeable.*

## Start here / Commencer ici

| Your goal / Votre objectif | Next step / Prochaine étape |
| --- | --- |
| Explore without installing / Découvrir sans installer | [Nine views & reports (EN)](https://mmxb88.github.io/QryptPath/desktop-preview.html) · [Neuf vues et rapports (FR)](https://mmxb88.github.io/QryptPath/desktop-apercu.html) |
| Evaluate on Windows x64 / Évaluer sous Windows x64 | [Download the evaluation pilot / Télécharger le pilote](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts) · [Guide FR/EN](docs/WINDOWS-PILOT-EVALUATION.md) |
| Understand a migration case / Comprendre un cas de migration | [Fictional assessment / Exemple fictif](docs/FIRST-MIGRATION-ASSESSMENT.md) |
| Check technical scope / Vérifier le périmètre | [Capabilities / Fonctionnalités](docs/PRODUCT-CAPABILITIES.md) · [Current status / État actuel](docs/PRODUCT-REVIEW-STATUS.md) |

The available pilot supports local CSV/JSON inventory, dependency assessment, read-only Windows certificate collection, revision comparison, reports and encrypted workspaces. It is unsigned and intended for evaluation with fictional data on an authorized test machine. Do not bypass security controls.

Le pilote disponible prend en charge l’inventaire local CSV/JSON, l’analyse des dépendances, la collecte des certificats Windows en lecture seule, la comparaison de révisions, les rapports et les espaces chiffrés. Non signé, il est réservé à l’évaluation avec des données fictives sur une machine autorisée. Ne contournez pas les protections de sécurité.

## Product progress / Avancement du produit

**December 15, 2026 · December qualification / 15 décembre 2026 · Qualification en laboratoire**

| Milestone / Jalon | Latest result / Dernier résultat |
| --- | --- |
| Windows installation / Installation Windows | Reference Setup reproduced exactly; 2,746 installed files verified. / Setup de référence reproduit à l’identique ; 2 746 fichiers installés vérifiés. |
| Encrypted storage / Stockage chiffré | SQLCipher 4.21.0 with OpenSSL 3.5.10 loaded in the installed product. / Chargement vérifié dans le produit installé. |
| Bilingual reporting / Rapports bilingues | Two FR/EN PDFs generated from the installed product and checked independently. / Deux PDF FR/EN générés et vérifiés indépendamment. |
| Professional access / Accès professionnel | Entitlement registry tested separately over HTTPS with fictional subscriptions. Integrated login and Pro/MSP entitlements remain open. / Registre testé séparément en HTTPS avec des abonnements fictifs. Connexion intégrée et droits Pro/MSP à qualifier. |

These are private laboratory results summarized for transparency, not a production certification. New candidate installers, including RC02, are not distributed; no paid subscription is available. The public pilot is separate. / Ces résultats de laboratoire privé sont résumés par transparence, sans certification de production. Les nouveaux installateurs, dont RC02, ne sont pas distribués ; aucun abonnement payant n’est disponible. Le pilote public est distinct.

[**Full qualification status / État complet de qualification**](docs/PRODUCT-REVIEW-STATUS.md)

## Planned plans / Offres prévues

| Professional | MSP |
| --- | --- |
| **29 CAD/month · mois** | **99 CAD/month · mois** |
| Organization reports / Rapports d’organisation | Managed reports and fleet supervision / Rapports et supervision de parc |

Commercial access is not open yet. / L’accès commercial n’est pas encore ouvert.

[Express interest / Manifester votre intérêt](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml) — public form; no customer data or personal contact details. / Formulaire public, sans données client ni coordonnées personnelles.

## Documentation & evidence / Documentation et preuves

[Architecture](docs/PRODUCT-ARCHITECTURE.md) · [Engineering evidence / Preuves techniques](docs/PRODUCT-ENGINEERING-EVIDENCE.md) · [CLI quickstart](docs/QUICKSTART-CLI.md) · [MSP evaluation](docs/MSP-EVALUATION-PATH.md) · [Security / Sécurité](SECURITY.md)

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

---

Founded by **Maher Daoud-Brikci**. [MIT source license](LICENSE); third-party components have separate redistribution conditions.
