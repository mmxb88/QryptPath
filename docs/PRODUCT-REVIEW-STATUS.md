# Versions et limites / Versions and boundaries

- **Disponible / Available:** [documentation du pilote Windows](WINDOWS-PILOT-EVALUATION.md), [guide MSP](MSP-EVALUATION-PATH.md) et [évaluation source](QUICKSTART-CLI.md).
- **En revue / In review:** [sources du candidat](https://github.com/mmxb88/QryptPath/tree/review/ub-qryptpath-tls-evidence-03), [rapport de qualification](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/release-candidate-01/QUALIFICATION.md) et [démonstration fictive FR/EN](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/release-candidate-01/README.fr.md). Les travaux de validation et les nouveaux binaires restent distincts du pilote publié.
- **Recherche / Research:** [état historique de la documentation principale](https://github.com/mmxb88/QryptPath/blob/b451ca1cfeb28a457bc4f57994432630c0c30856/README.md). Une expérimentation ne remplace pas un essai du produit distribué.
- **Prévu / Planned:** les deux offres commerciales restent séparées de la démonstration. Aucune souscription ni promesse de production.

La provenance Git identifie des sources. Un SHA-256 vérifie des octets. Seule une signature d’éditeur vérifiée concerne l’identité du signataire du binaire.

## Écart entre les sources et l’installateur / Source and installer boundary

La [revue des preuves SSH](https://github.com/mmxb88/QryptPath/blob/af3ca152cc8eb01f7e1c69bd726691cf3d02935c/docs/SSH-DESKTOP-01.md) est accessible dans le Desktop de la branche de revue. Elle n’est pas incluse dans le ZIP pilote ni dans le Setup basé sur `672318b`. Le banc graphique utilise un fichier local de démonstration : il ne lance pas SSH et n’atteste aucune négociation distante.

[Offline SSH evidence review](https://github.com/mmxb88/QryptPath/blob/af3ca152cc8eb01f7e1c69bd726691cf3d02935c/docs/SSH-DESKTOP-01.md) is in the Desktop review branch. It is not part of the pilot ZIP or the installer built from `672318b`. The native GUI test uses a local sample and does not attest to a remote negotiation.

## Dernier assemblage privé / Latest private assembly

Le candidat [af3ca15](https://github.com/mmxb88/QryptPath/commit/af3ca152cc8eb01f7e1c69bd726691cf3d02935c) inclut les preuves SSH hors ligne. Sur Windows de laboratoire, l’application réellement installée a réussi les suites de 116 régressions, 32 contrôles ciblés et 20 contrôles SSH. Le Setup embarque Python 3.14.11 et Tk 9.0.5. Il reste non signé et non proposé au téléchargement; Windows vierge et redistribution à qualifier.

The af3ca15 candidate includes offline SSH evidence review. The installed Windows lab app passed the 116-test regression suite, 32 focused checks and 20 SSH checks. The new installer is unsigned and not available for download. Clean Windows and redistribution remain open. [Source build scope](https://github.com/mmxb88/QryptPath/blob/763b1f2bf72584c9230032a5e6f3c613a6ab5c18/packaging/windows/desktop-setup-01/README.md).

## Candidat de distribution en laboratoire / Distribution candidate in the lab

**RELEASE-CANDIDATE-02 : non disponible au telechargement.** Les composants Desktop du candidat ont ete testes sur Windows avant installation. Le Setup reste non signe. Le cycle d'installation sur Windows x64 vierge et la verification d'editeur restent a qualifier. Le pilote public reste distinct et inchange.

**RELEASE-CANDIDATE-02: not available for download.** The Desktop payload was tested on Windows before installation. The Setup is unsigned. The clean Windows x64 installer lifecycle and publisher verification are not yet qualified. The existing public pilot stays separate and unchanged.

## Revue intégrée / Integrated review

### C07 — Setup reproductible, distribution non admise / Reproducible Setup, not cleared for distribution

Deux assemblages Windows ont donné la même charge utile et le même Setup non signé. Le SBOM recense 2 748 fichiers. Sur la [révision C07](https://github.com/mmxb88/QryptPath/tree/2d02f379641f733851ff740188782d012c9d8939), 75 contrôles Windows et 126 Linux ont réussi. **La désinstallation après interruption a laissé sept dossiers d’installation.** Les données de laboratoire ont été préservées. Aucun binaire C07 n’est distribué ; l’admission du runtime, la redistribution, la signature et l’accès professionnel de bout en bout restent ouverts. [Journaux](https://github.com/mmxb88/QryptPath/actions/runs/49216718353).

Two Windows lab builds reproduced the payload and unsigned installer. The SBOM covers 2,748 files. **Seven installation folders remained after uninstall following an interrupted setup.** Test data was preserved. C07 is not distributed; runtime, redistribution, signing and end-to-end professional access remain open.

### C06 — Setup Windows x64 interne / Internal Windows x64 Setup

**Qualifié en laboratoire, non téléchargeable / Lab-qualified, not downloadable.** [Journaux / Logs](https://github.com/mmxb88/QryptPath/actions/runs/49208500305) : 75 contrôles Windows et 94 Linux ; installateur testé sur un runner sans QryptPath, avec Microsoft CRT déjà présent. Installation, raccourci, mise à niveau, réparation et désinstallation ; espace et clés de laboratoire préservés. Le Desktop installé a exercé l’analyse, les rapports, la sauvegarde et la restauration sous le même compte. Aucune activation d’une base restaurée.

The SBOM covers all 2,748 reviewed payload files. Bit-for-bit reproduction, full redistribution/signing admission, customer Windows and production professional access remain open. This is not the downloadable pilot or RC02. [C06 scope](https://github.com/mmxb88/QryptPath/blob/c70f9efb30c8bd470a4400905a2bb817a4662543/docs/PRODUCT-CONSOLIDATION-06.md).

[PRODUCT-CONSOLIDATION-01](https://github.com/mmxb88/QryptPath/blob/964ad2b06f379190fddab611eb0b8574cfaf94ec/docs/PRODUCT-CONSOLIDATION-01.md) is a source-only laboratory candidate, not a downloadable installer or a production release. Le pilote publié et RC02 restent distincts. PDF, restauration intermachine, validation d’accessibilité réelle et étude opérateur restent à qualifier.
