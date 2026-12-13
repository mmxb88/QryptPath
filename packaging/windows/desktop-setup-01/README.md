# DESKTOP-SETUP-01 — QryptPath (laboratoire Windows x64)

Ce Setup installe le **planificateur Desktop Tk indépendant**, pas le client commercial WinForms ni son parcours Keycloak/Stripe. Il est limité à des répertoires de laboratoire explicitement nommés; aucune clé de registre, tâche existante, configuration Python globale, installation R4/R5 ni raccourci du bureau réel n’est modifié.

## Construire et vérifier en privé

- Code applicatif A : `fc51484bc6e911e677436dec8813485f3b7b8c5a`; B : `d21112241219578bec171a4bac359cec43e2a734`.
- Utilise le ZIP natif Windows x64 Python 3.14.5 déjà en cache. Sa SHA-256 `c66c6e75aba5cc0434541089127557010da2af9f6ef653abc14bdb694fdf3594` correspond au [manifeste officiel PSF](https://www.python.org/ftp/python/3.14.5/windows-3.14.5.json). Aucun téléchargement ni installation externe. Le système Python installé n’est pas copié.
- Sous-ensemble natif Tcl/Tk 8.6.15 de ce ZIP. `python314._pth` restreint la recherche à cinq chemins internes; `-I -B` conserve l’isolation utilisateur/environnement; les chemins de Tcl/Tk sont fixés dans le lanceur au runtime sélectionné. Les DLL Python/Tk du produit source sont préexistantes, pas recompilées.
- Crypto 51.0.1 et les dépendances sont réutilisées du staging local R4 : 165 fichiers vérifiés au SHA-256 avant copie. Le manifeste de référence R4 est épinglé par le script.
- Le Setup C# incorpore le payload ZIP, valide l’empreinte à chaque démarrage et lance son interpréteur par **chemin absolu**. L’installation vérifie chaque fichier avant activation; l’activation remplace un seul reçu local. Le rollback réactive une version précédemment vérifiée. La désinstallation révoque le chemin actif en retirant les charges de laboratoire de façon réversible et ne manipule pas les données séparées.

```powershell
py -3.12 -B packaging/windows/desktop-setup-01/stage.py '<cache CPython exact>' '<dossier R4 autorisé>' '<stage neuf>' '<commit A ou B>'
py -3.12 -B packaging/windows/desktop-setup-01/build.py '<stage vérifié>' '<sortie privée neuve>'
py -3.12 -B packaging/windows/desktop-setup-01/native_lifecycle.py '<Setup A>' '<Setup B>' '<stage A>' '<stage B>'
```

Le Python système ne sert qu’à exécuter les scripts **de construction et de test**, pas le Setup ni l’application installée. Le test fournit un PATH sans Python et des variables hôtes Python/Tcl pointant vers une fixture étrangère; l’application installée doit n’utiliser que ses composants épinglés.

## Limites

Ne pas exposer ce binaire. Setup non signé, variante de laboratoire seulement, pas un MSI de production. Le paquet réutilise Python 3.14.5, [supplanté par une révision de maintenance](https://www.python.org/downloads/release/python-3145/), et Tcl/Tk 8.6.15. Avant diffusion, requalifier un couple Python/Tk maintenu, compléter les notices exactes de distribution Tcl et CRT, vérifier tous les composants et les signatures applicables, et obtenir décision humaine. Les notices CPython, Tk et des dépendances présentes sont préservées; cet assemblage ne constitue pas un dossier de redistribution. Les binaires restent sur le PC, pas dans le paquet de preuves.

La reprise interrompue du laboratoire est un cas injecté avant activation; elle ne démontre ni la durabilité après coupure physique ni la sûreté d’une mise à jour concurrente avec un Desktop déjà ouvert. Le test importe uniquement des données synthétiques locales, ne configure aucun accès commercial, et ne divulgue ni secret DPAPI ni donnée métier.

Prochaine construction, non exécutée : [archive complète Windows x64 Python 3.14.11](https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.zip), SHA-256 publiée par [le manifeste PSF](https://www.python.org/ftp/python/3.14.11/windows-3.14.11.json) : `3cc72b5a42e613a1927f9fcf8c595760164fb488ec86db37bda4d6c6f0e75d6e`. Ne pas substituer la variante embeddable sans Tk. La version maintenue n’est pas présentée comme validée par le présent essai.
