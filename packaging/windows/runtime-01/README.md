# WINDOWS-RUNTIME-01 : runtime autonome de qualification (outils source de laboratoire)

Les mesures natives ci-dessous concernent la base locale CONSOLIDATION-01. Cette branche publie les outils source, pas le runtime assemblé.
Le test Windows du registre échouait sous Python 3.14.5 avec des paquets injectés via `PYTHONPATH` : la tâche sécurisée les ignorait intentionnellement avec `-E -s`. Le correctif porte sur l’assemblage local, pas sur le produit, ses assertions ou les paramètres de protection.

## Assemblage reproductible

Utiliser les mêmes fichiers **déjà présents et approuvés** du staging R4 : Python autonome 3.14.11 et `cryptography` 51.0.1. Le manifeste R4 observé a SHA-256 `551ebe478e114ef0e7c8e5fdc5065dd62a822850e62e0f1ac962d35410b6b45a`. Aucun téléchargement ni installation de paquet. La provenance de confiance du manifeste est un prérequis; un hash n'est pas une signature.

```powershell
py -3.12 -B packaging/windows/runtime-01/stage.py --source <stage-R4> --manifest <manifeste-R4> --manifest-sha256 <SHA256-manifeste> --repo . --commit <SHA-du-candidat> --destination <répertoire-privé-neuf>
```

Le script ne déploie aucun service. Il vérifie le manifeste, refuse l'excédent, les liens, les points de réanalyse, les collisions de noms et tout écart de digest. Le seul enregistrement de chemins CPython permis contient `python314.zip`, `.`, `..\vendor` et `..\app`; ni `import site` ni cache externe. 419 fichiers copiés puis lus et revérifiés : 37 runtime, 165 vendor, 217 sources et fichiers suivis qryptpath. Le fichier READY n'est écrit qu'à la fin. Aucun contenu de staging n'est destiné à GitHub.

## Contrôles natifs

- `runtime\python.exe -E -s -B -m qryptpath.offline_inventory_supervisor --help` : sortie 0, dépendances exclusivement internes. Le test de départ inchangé confirme le premier reçu authentifié et l’arrêt coopératif sur le planificateur Windows réel : 1/1, 20,248 s.
- Vérification séparée, avec `native.py --restart` : 1/1, 23,790 s. Deux véritables démarrages de la tâche de laboratoire, reçus authentifiés séquences 1 et 2, arrêts coopératifs, reprise vérifiée, ancien checkpoint et secret DPAPI inchangés, aucun 3e cycle. Le module mis dans un `PYTHONPATH` de test est visible par le Python ordinaire mais invisible sous le runtime autonome.
- Les deux passages retirent leur seule tâche de laboratoire et comparent les empreintes des définitions QryptPath préexistantes (1 avant, 1 après, même empreinte). Aucun réglage des tâches existantes n'est changé.
- Prévol du stage : 5/5 sur fixtures propres, digest erroné, manifeste divergent, module non déclaré et chemin `import site` refusés.
- L'installateur et la désinstallation du produit n'ont pas été exercés sur ce candidat; les essais prouvent la conservation du checkpoint et de DPAPI entre arrêts/reprises, pas lors d'un remplacement d'application. Le runtime autonome ne fournit pas Tk. L'interface historique doit être qualifiée sur le Python Windows avec Tk, séparément de la tâche native autonome. Aucun parcours commercial ni accès sensible lancé.

Pour reproduire le test natif inchangé à partir du dossier source consolidé, après assemblage et en session Windows interactive autorisée :

```powershell
& '<stage>\runtime\python.exe' -E -s -B packaging/windows/runtime-01/native.py --original-test (Resolve-Path tests/test_offline_planner.py)
& '<stage>\runtime\python.exe' -E -s -B packaging/windows/runtime-01/native.py --original-test (Resolve-Path tests/test_offline_planner.py) --restart
py -3.14 -B packaging/windows/runtime-01/host_suite.py --stage '<stage>'
```

Le dernier contrôle exclut **exactement** le test du planificateur exécuté sur le runtime autonome; il ne simule pas son résultat. Aucun seuil ni assertion historique n'est changé.
