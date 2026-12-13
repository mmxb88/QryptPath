# WINDOWS-INSTALLER-LAB-01 : installation autonome Windows privée

L’installateur en ligne de commande concerne le **runtime de collecte** du laboratoire, pas un Setup Desktop/MSI. Il ne configure ni service, ni registre, ni raccourci; aucune tâche permanente ou existante n’est modifiée. Il exige un dossier neuf nommé `QryptPath-RuntimeInstaller-Lab-*` et un dossier de données frère explicitement indiqué. Ni R4 ni R5 ne sont modifiés.

## Deux charges réelles qualifiées

Deux charges locales de laboratoire ont été vérifiées (A : 419 fichiers, B : 421). Les charges et leurs preuves ne sont pas distribuées avec cette branche.

Charges assemblées par `packaging/windows/runtime-01/stage.py` depuis le runtime R4 déjà présent, sans téléchargement. Aucun binaire, fichier de données ou secret ne fait partie du diff.

## Résultats natifs

1. Installation A : copie puis vérification SHA-256 de chaque fichier avant activation. Sous le runtime installé A, un processus détaché indépendant effectue une collecte DPAPI sur des données synthétiques; le checkpoint et son observation sont authentifiés (séquence 1).
2. Mauvaise empreinte B : refus, sortie 2. A reste actif et les données ne changent pas.
3. Interruption **injectée avant le remplacement du reçu d’activation** : B peut être validé et préparé, mais A reste seul actif. Aucun résultat d’essai de coupure réelle ne peut en être déduit.
4. Mise à niveau B : sortie 0. Le nouveau runtime authentifie la même séquence 1 et la même observation, sans transformer les données.
5. Retour A : sortie 0. Le runtime antérieur authentifie la même séquence 1. L’ancien checkpoint, la projection et les données DPAPI restent inchangés.
6. Désinstallation : activation supprimée et dossier des charges déplacé sous un nom de retrait à l’intérieur du seul laboratoire. Aucun runtime accessible sous le chemin actif; retrait réversible; aucun effacement des données. Vérification depuis le runtime B indépendant : séquence authentifiée 1, une observation, mêmes SHA-256 pour les neuf fichiers de données de test.

Un verrou Windows sérialise les invocations coopérantes. Les charges sont dans des emplacements nommés par leur empreinte, et un reçu `active.json` est remplacé par une seule opération locale après validation. Ce n’est pas une garantie de persistance après coupure; aucun installateur Desktop, mise à jour signée, synchronisation distante, migration de données ni scénario Windows « fichier occupé » n’a été qualifié. Le logiciel ne doit pas être exécuté pendant le retrait de son emplacement de laboratoire.

## Reproduction

```powershell
py -3.12 -B packaging/windows/runtime-lab-installer-01/native_lifecycle.py '<stage-A>' '<stage-B>'
```

Ce lanceur utilise les commandes réelles de l’installateur dans un espace temporaire isolé. Il ne rejoue aucune tâche planifiée. Le processus de qualification et les charges sont strictement locaux; aucun compte externe, publication ou coût.

### Portée de la provenance

Le pin de `SHA256SUMS` valide le contenu de la charge, pas l’identité déclarée dans le fichier `READY`. Le validateur expose cette dernière seulement comme `declared_commit`. Dans le laboratoire, une vérification séparée a comparé chaque fichier applicatif à une archive Git de la révision exacte. Ce contrôle distinct ne signe pas le reçu READY et ne remplace pas une signature d’éditeur.
