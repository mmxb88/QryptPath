# QryptPath — Parcours guidé / Guided review

Candidat Tk distinct, sur l'index Windows SQLCipher de revue, avec une base de laboratoire et un droit synthétique. Aucune modification du pilote distribué, de RC02 ou d'af3ca15.

- **Analyser / Analyze** : l'organisation et la source locale sont explicites. Autoriser la lecture puis cliquer sur Analyser ; aucun identifiant n'est nécessaire. Le filtre exact est facultatif. Le chargement initial ne retourne que la première page du périmètre déjà autorisé, avec lecture limitée et pagination. Il ne prétend pas collecter un nouvel inventaire.
- **Comprendre / Understand** : choisir une observation si besoin ; les cas sans résultat et les informations inconnues restent distincts. Les détails experts sont séparés. Une bascule FR/EN reconstruit la vue courante.
- **Planifier / Plan** : séparer l'action proposée de sa vérification ; aucune action réseau ou système. Une fois l'observation choisie, **Rapport / Report** ouvre un aperçu dans l'application en une interaction. Il ne s'agit pas d'un export.
- L'accès est revérifié et l'index fermé après changement de périmètre ; le rapport et l'organisation précédente sont effacés. Cela teste le garde de l'interface et le stockage local, pas une révocation Keycloak de bout en bout.

## Reproduire / Reproduce

Lancer [le workflow Windows ciblé](../.github/workflows/ultra-simple-ux.yml) via un changement examiné sur la branche de revue. Le job lance le module UI et le test de modèle ; la première passe a vérifié deux tests sur Windows Server 2022 natif hébergé, Python 3.12.10, avec Tk, SQLCipher, NTFS et DPAPI. Le doigt, la souris et le lecteur d'écran d'un utilisateur ne sont pas simulés comme une étude réelle. Le code ne modifie pas les protections du poste de l'utilisateur. Voir [le protocole de mesure des opérateurs](ULTRA-SIMPLE-UX.md) pour la prise en main, la compréhension et les mesures à grande échelle.

Prochaine étape concrète : relier une **nouvelle collecte native en lecture seule** au bouton Analyser avec affichage des sources et accord préalable, puis évaluer le parcours avec des opérateurs consentants. Aucun objectif de temps utilisateur, d'accessibilité complète ou de latence sur grands inventaires n'est déclaré atteint.

### Résultat vérifié

Révision candidate `8250cd1c2a28972215136bcc0ae236438025c54f`, [job Windows final](https://github.com/mmxb88/QryptPath/actions/runs/49166729234/job/151247871094) : **2/2 tests**, 1,751 s, sortie 0. Le test Tk couvre également l'affichage du périmètre avant consentement, 1024×768 puis 900×640 et l'effacement de l'organisation après changement de session. Le test de modèle complémentaire utilise des données fictives. Les contrôles par invocation des widgets ne prouvent ni la facilité de découverte des boutons, ni la compatibilité lecteur d'écran et zoom élevé, ni une qualification sur le PC de Maher.

SHA-256 du module : `b5e73f43bb809a6a97b6f594b9ec147242384d54ebcafa4e5c3be936c25960b1` ; du test Tk : `8468133d7489372cbe34dd4e0cd55b9bc7e576222d7b9e9fdb4624b5f391ef10`.
