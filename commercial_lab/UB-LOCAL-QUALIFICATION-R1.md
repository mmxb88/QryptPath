# QryptPath — qualification locale initiale, 11 décembre 2026 UTC

Portail : base `9a780f2f8db4f890f73ca46e527e22444bc7c756` sur la branche source `product/oauth-portal-r1`. Inventaire : `5b77adeae2ca030bf30fdef90533911fea368a43` sur `product/offline-planner-r1`. Ce lot est une branche de revue indépendante, sans fusion ni publication de binaire.

## TESTÉ et VALIDÉ dans le périmètre ci-dessous

- Windows 10 natif, Python 3.12.10 dans un venv : 52 réussis, 0 échec, 1 ignoré car réservé à SIGKILL/flock sous Linux. `pip check` réussi. Debian WSL2, Python 3.13.5 dans un venv stdlib : 53 réussis, 0 échec, 0 ignoré, dont le test d'arrêt brutal dans son processus de qualification. Aucun paquet externe requis pour ce sous-ensemble.
- Les deux nouveaux tests appellent vraiment `run_oauth_integrated` : SQLite neuf, deux écouteurs HTTP de boucle locale, état de connexion et PKCE corrélé, cookie opaque, rapport sur le bon locataire, refus du niveau MSP, révocation de droit après événement synthétique signé, arrêt et fermeture des écouteurs. Un port local déjà occupé ne laisse pas de service démarré. Identité et facturation sont **fictives** dans ces essais.
- Inventaire Windows : lecture seule du magasin racine système avec le collecteur livré, comparaison du total à l’API Windows via PowerShell, résultats concordants. Aucune donnée du magasin copiée dans ce dépôt. Mesure ponctuelle sous la seconde après démarrage chaud du collecteur. Ce contrôle ne démontre ni la confiance de la chaîne, ni l’exhaustivité sur la machine.

## CORRIGÉ dans le banc

- Une connexion de lecture SQLite restait ouverte après la sortie de son bloc de transaction. Fermeture explicite avec `contextlib.closing`, en reprenant la correction ciblée déjà faite sur une autre branche. Reproduction Windows initiale : un échec de nettoyage `WinError 32`.
- Les contrôles de rejets HTTP fondés uniquement sur les en-têtes envoient désormais uniquement les en-têtes. Windows a parfois interrompu la réception d’un statut (`WinError 10053`) lorsque le client envoyait déjà un corps que le serveur ne devait pas lire. Un contrôle séparé conserve ce cas et exige qu’aucune donnée n’ait été écrite. Le statut exact reste exigé dans les contrôles d’en-têtes ; le serveur n’a pas changé. Cela ne garantit pas le statut reçu par un client en cas de fermeture anticipée.

## BLOQUÉ ou NON EXÉCUTÉ

- Le nouveau point d’entrée n’a pas été qualifié avec le vrai fournisseur Keycloak ou dans Chrome sur le PC. Le banc natif publié attend le port 443 de boucle locale, déjà occupé ; aucun service existant n’a été déplacé. L’ancienne [CI Keycloak](https://github.com/mmxb88/QryptPath/actions/runs/48715457418) a réussi, mais n’appelle pas ce point d’entrée.
- Aucun webhook réellement émis par Stripe sur ce lot ; aucun paiement Live/test effectué. Tarifs de référence conservés : Professional 29 CAD/mois, MSP 99 CAD/mois. La vérification indépendante du système Debian n’équivaut pas à un inventaire Linux exécuté par QryptPath.
- Aucun déploiement, changement de forfait, secret ni frais. Prochaine priorité : environnement Keycloak dédié sans conflit, véritable Chrome avec sandbox actif, puis livraison directe/test-only Stripe et inventaire Linux concordant.

Revue Codex WSL2 : le banc vérifie désormais le remboursement fictif écrit dans SQLite et la purge du droit après arrêt. Le traitement des erreurs imprévues des gestionnaires HTTP reste une priorité de durcissement ; aucune assertion de fiabilité en production.
