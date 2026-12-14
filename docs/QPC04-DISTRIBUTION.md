# QryptPath · Consolidation 04 — assemblage interne

**Non admissible à la distribution.** Ce ZIP est une photographie reproductible de fichiers source sélectionnés, pas un Setup ni un Desktop autonome. Il ne contient ni les données et secrets du PC, ni les anciennes charges utiles RC02/af3ca15, ni de roues Python, licences tierces, exécutables, fichiers de test ou clés. Aucun assemblage de production ni déploiement.

## Reproduction

Sur une copie de travail privée et immobile, examiner la liste explicite `distribution/consol04-source-list.json` et vérifier la provenance de chaque fichier. Le point de départ est `174d233d87adba3914be8ed7cd30cbfd379f8fcd` (Consolidation 03, issue du candidat `b48061dee7b9ee8b5487721af21ef9fb6fa0349d`). Les modifications de Consolidation 04 sont identifiées par condensat; le commit de départ n'est pas le commit des sources modifiées.

```sh
python distribution/assemble_internal_consol04.py --root . \
  --base-commit 174d233d87adba3914be8ed7cd30cbfd379f8fcd \
  --source-list distribution/consol04-source-list.json \
  --output /tmp/QryptPath-PC04-source-review.zip
```

Rejouer vers un deuxième fichier et comparer les deux ZIP octet pour octet. Exécuter ensuite `python -m distribution.verify_internal_consol04 /tmp/QryptPath-PC04-source-review.zip`. Le ZIP refuse d'écraser un fichier existant. `assembly/source-manifest.json` recense les tailles et SHA-256 de chaque source empaquetée. `assembly/sbom.cdx.json` recense les mêmes fichiers en [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/). Le manifeste et le SBOM sont des métadonnées auto-générées. L'empreinte extérieure couvre l'ensemble; elle n'est ni une preuve d'identité d'éditeur ni un droit de redistribution. Le SBOM marque explicitement la composition et les dépendances comme incomplètes : aucun graphe d'import non vérifié, inventaire d'un installateur, ou constat d'absence de vulnérabilités.

Le générateur utilise la bibliothèque standard. Il limite l'entrée à une liste de sources Python explicite et rejette chemins non canoniques, collisions de casse et liens symboliques. Ce contrôle ne remplace ni la revue humaine des sources ni un contrôle anti-secrets. La copie de travail ne doit pas être modifiée concurremment pendant l'assemblage.

## Admission future de la distribution Windows x64

| Composant | Preuve et décision nécessaires |
|---|---|
| Sources QryptPath | Figer le commit complet et l'arbre; vérifier les notices et les droits de toute contribution et ressource embarquée. |
| CPython + Tcl/Tk | Partir de distributions officielles et verrouiller version, architecture et SHA-256 des fichiers réellement intégrés; joindre licences et notices. Ne pas transposer la qualification de RC02. |
| SQLCipher et bibliothèques cryptographiques | Inventorier les composants embarqués dans les wheels et binaires natifs et observer DLL/versions effectivement chargées; examiner licences, vulnérabilités, et relations de dépendances de la charge finale. |
| Rapports PDF | Identifier ReportLab, Pillow, dépendances et polices effectivement distribuées; vérifier chaque notice et tout droit de réutilisation des polices. pypdf reste un outil de tests, sauf preuve d'un usage runtime. |
| Microsoft CRT | Étudier un prérequis officiel, sans intégrer les DLL dont les droits ne sont pas établis; documenter la version, qualifier le refus sans prérequis et le cycle sans endommager les données. |
| Setup et signature | Générer hors du dépôt et qualifier le fichier exact sur Windows x64 vierge autorisé : premier démarrage sans terminal, installation, mise à niveau, restauration, désinstallation, interruptions et DPAPI. Préparer Authenticode et tester l'identité de signataire sur le binaire signé; aucun achat ni signature à ce stade. |

`distribution/consol04-window-ci-reference.json` est un relevé historique des cinq roues Windows CPython 3.12 utilisées comme intrants de revue. Les cinq SHA-256 ont été recalculés sur les archives présentes et concordent. Ce relevé ne fixe pas le runtime, les binaires natifs ni les licences du futur Setup; il ne vaut pas droit de redistribution et les roues ne sont pas incluses dans cette photographie.

Avant toute distribution : générer le SBOM de la **charge utile exacte** après assemblage, rapprocher les imports et dépendances natives, joindre toutes les notices, vérifier les droits et les vulnérabilités des composants exacts, puis refaire la qualification intégrée Windows/Linux et les parcours Windows sur l'installateur identifié. Maintenir la récupération portable verrouillée et confirmer qu'aucune restauration ou rotation ne remplace automatiquement la base active.
