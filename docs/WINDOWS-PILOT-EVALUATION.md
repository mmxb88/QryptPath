# Windows MSP Pilot — evaluation guide / Guide d’évaluation

**Release:** [0.1.0-msp-pilot.1-win-lts](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts). This guide applies only to the published frozen executable, not later source candidates.

## Choisir son parcours / Choose a path

- **Voir sans installer / See without installing:** [aperçu FR](https://mmxb88.github.io/QryptPath/desktop-apercu.html) · [EN preview](https://mmxb88.github.io/QryptPath/desktop-preview.html). Captures et rapports fictifs du candidat / fictional candidate screenshots and reports.
- **Évaluer le pilote / Evaluate the pilot:** suivez le guide ci-dessous sur un Windows x64 de test autorisé / follow the guide below on an authorized Windows x64 test machine.
- **Suivre RC02 / Follow RC02:** [état de distribution / distribution status](PRODUCT-REVIEW-STATUS.md). Nouveau Setup non téléchargeable / new Setup not available for download. The pilot does not include every feature shown.

## English

### Start an assessment
1. Use an authorized Windows x64 evaluation environment with the Microsoft Visual C++ v14 x64 runtime. Download the [portable ZIP](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip) and [SHA256SUMS.txt](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt).
2. In PowerShell, in the download directory, run `Get-FileHash -Algorithm SHA256 -LiteralPath .\QryptPath-MSP-pilot.1-win-lts-x64.zip`. Compare the whole digest with SHA256SUMS.txt. The release metadata records `9c9558fdec2326d682400962df7a0dbacf8c9fa9a70bfdc9d01baec648b562fb`. A matching hash is not a publisher signature.
3. Extract the whole application folder and launch QryptPath.exe. The executable is unsigned; do not bypass OS or organization security controls. Keep assessment files outside the application directory.
4. Save the [fictional sample inventory CSV](https://raw.githubusercontent.com/mmxb88/QryptPath/v0.1.0-msp-pilot.1-win-lts/examples/msp-pilot.csv) locally. Import it, select a fictional tenant identifier and hypothetical quantum horizon, and analyze. Review roles, dependencies, classifications and timing exposure.
5. Export a local assessment report to a new path. For the encrypted workspace, evaluate creation, revision history, comparison and backup/restore using fictional inventories and separately protected recovery material. Verify restored data by reopening the restored workspace; do not overwrite existing data.

### What the result means
The review order is a heuristic, not an executable migration order. The dependency-only critical path is a lower bound, not a staffed schedule. The timing margin compares declared confidentiality lifetime and migration duration with a hypothetical quantum horizon, not a forecast. Read-only Windows certificate collection provides observations, not verified TLS usage or network discovery.

### Safety and scope
Fictional data only. The pilot is single-operator and not production-approved. Source inventories and exported reports may remain plaintext; DPAPI-only keys may become unrecoverable after account or machine loss. No Windows 10 clean-install qualification. No automatic remediation, network-wide discovery, released multi-user service, independent audit or physical TPM assurance. Source-only TLS and advanced planning features must not be assumed to exist in this executable.

## Français

### Réaliser une première évaluation
1. Utilisez un environnement d’évaluation Windows x64 autorisé avec le runtime Microsoft Visual C++ v14 x64. Téléchargez le [ZIP portable](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/QryptPath-MSP-pilot.1-win-lts-x64.zip) et [SHA256SUMS.txt](https://github.com/mmxb88/QryptPath/releases/download/v0.1.0-msp-pilot.1-win-lts/SHA256SUMS.txt).
2. Dans PowerShell, depuis le dossier de téléchargement, exécutez la commande indiquée ci-dessus et comparez l’empreinte complète avec SHA256SUMS.txt. Une empreinte identique n’est pas une signature d’éditeur.
3. Extrayez le dossier complet et lancez QryptPath.exe. L’exécutable n’est pas signé : ne contournez aucune protection système ou organisationnelle. Conservez les données hors du dossier de l’application.
4. Enregistrez l’[inventaire CSV fictif](https://raw.githubusercontent.com/mmxb88/QryptPath/v0.1.0-msp-pilot.1-win-lts/examples/msp-pilot.csv), importez-le, choisissez un identifiant client fictif et un horizon quantique hypothétique. Analysez les rôles, dépendances, classifications et expositions temporelles.
5. Exportez un rapport vers un nouveau fichier. Évaluez l’espace chiffré, les révisions, leur comparaison et la sauvegarde/restauration avec des inventaires fictifs et des éléments de récupération protégés séparément. Vérifiez la restauration en rouvrant l’espace restauré, sans écraser les données existantes.

### Interprétation et limites
L’ordre de revue est heuristique. Le chemin critique est une borne inférieure fondée sur les dépendances, pas un calendrier doté de ressources. La marge temporelle est un scénario, non une prévision. La collecte de certificats Windows en lecture seule ne démontre pas leur usage TLS ni une découverte réseau.

Données fictives exclusivement. Pilote mono-opérateur, non approuvé pour la production. Les fichiers sources et rapports peuvent rester en clair. Les clés DPAPI seules peuvent être perdues avec le compte ou la machine. Pas de qualification d’installation propre Windows 10, de correction automatique, de découverte réseau globale, de service multi-utilisateur publié, d’audit indépendant ni de qualification TPM physique. Les fonctions TLS et de planification avancée décrites dans les sources ne sont pas nécessairement incluses.

## Evidence / Références
- [Release notes / Notes de version](https://github.com/mmxb88/QryptPath/releases/tag/v0.1.0-msp-pilot.1-win-lts)
- [Frozen executable qualification / Qualification de l’exécutable](https://github.com/mmxb88/QryptPath/actions/runs/47605889930)
- [Capability map / Cartographie des capacités](CAPABILITIES.md)
- [Historical source guide / Guide des sources historiques](https://github.com/mmxb88/QryptPath/blob/v0.1.0-msp-pilot.1-win-lts/docs/MSP-PILOT-QUICKSTART.md) — mixes historical and source-only profiles; not a binary user manual.

No new execution is asserted by this guide. / Ce guide ne constitue pas une nouvelle qualification.
