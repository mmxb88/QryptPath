# PRODUCT-CONSOLIDATION-03 — continuité opérationnelle

Périmètre de laboratoire du candidat Consolidation 02
[`b48061dee7b9ee8b5487721af21ef9fb6fa0349d`](https://github.com/mmxb88/QryptPath/commit/b48061dee7b9ee8b5487721af21ef9fb6fa0349d).
Aucune activation, migration de base active, modification de RC02/af3ca15,
action Product Hunt ou relance du relais.

## Ce qui est livré et observé

- SQLCipher 4.20.0 réel (roue officielle sqlcipher3 0.6.5 épinglée,
  SHA-256 `fc60aa16b9fe676797cdfcb9988f0b7cc0fda1fe1b2d7fc31a8648c7c786ebf1`),
  Debian 13 cloud, CPython 3.12.16. La fixture contient le schéma du candidat
  au blob Git `37d79f8b9f9c16b52b8fdc74e7fa220865f2f1d9` et un historique fictif.
- Rotation par copie hors ligne, vers une génération distincte, avec nouvelle
  clé de 32 octets. Migration 1 vers 2 par le même index que le candidat;
  génération déjà en version 2 conserve le schéma. L'intégrité native, la
  provenance et l'égalité du contenu sont vérifiées. Aucun format de base
  incompatible ni remplacement automatique.
- Dix contrôles réels de SQLCipher et interruptions de processus, dont trois
  sorties forcées séparées : avant publication, juste après création du lien
  POSIX, et après publication complète. L'erreur EIO
  d'écriture est injectée, pas une panne matérielle observée. Le premier
  scénario permet de recommencer; celui du lien double est refusé; dans le
  troisième la copie vérifiée n'est pas activée. La source reste inchangée.
- Copie réelle d'un index d'environ 25,8 Mio, 384 blocs de preuve fictifs,
  au-delà des 16 Mio de l'assistant graphique : 27 025 408 octets source,
  26 988 544 octets destination, 1,8264 s de production et 0,3900 s de
  vérification sur une seule mesure, pic 45 740 Kio de RSS pour le processus
  de mesure. Le test n'est pas une qualification du fil d'interface, de
  la charge réelle ni des sauvegardes Windows. La limite graphique est inchangée.

## Protection contre le retour à un état ancien

Modèle de menace : un acteur pouvant remettre en place un ancien disque,
une ancienne sauvegarde ou une ancienne machine ne doit pas faire passer
un état ancien pour l'état courant. DPAPI, SQLCipher ou une signature
historique protègent la clé et l'intégrité, pas la fraîcheur en cas de
rollback des fichiers.

Pour un pilote entreprise, réserver à un service distinct, sous rôles
administratifs séparés, un compteur monotone par organisation avec
compare-and-swap sur (génération précédente, SHA-256 du prédécesseur).
Le service ne signe que sa tête durable actuelle après autorisation, liée au
défi aléatoire de l'appelant. Il doit refuser de signer une tête fournie par
le client. Réplique/journal conservé hors du domaine de restauration de
l'index; indisponibilité, réponse altérée, défi déjà utilisé ou ancienne
génération déclenchent le refus d'activation et, si autorisé, une inspection
de secours en lecture seule. L'intégration doit gérer notamment le résultat
indéterminé après commit du compteur et vérifier la décision à nouveau avant
tout accès. L'autorité ne peut pas rendre incopiables les sauvegardes et ne
protège pas si l'attaquant la contrôle aussi.

Le code vérifie la signature Ed25519 et les liaisons sur un défi frais.
La clé est locale et éphémère dans le banc : aucune autorité indépendante de
production, service, séparation administrative, gestion des clés ou
déploiement n'ont été qualifiés. La garde portable reste fermée.

## Reproduction et suites

Depuis l'archive, installer uniquement la roue Linux verrouillée dans un
environnement isolé : `python -m pip install --require-hashes --only-binary=:all:
--no-deps -r pinned.txt`. L'environnement de test doit disposer de
cryptography avec Ed25519. Puis `PYTHONPATH=. python -B -m unittest discover -s
tests -v -p 'test_continuity_consol03.py'` et `PYTHONPATH=. python -B
tests/run_continuity_volume_consol03.py`. Aucun démarrage ni ouverture de données
existantes; la fixture est recréée dans un répertoire jetable.

Prochain lot concret : réutiliser l'admission NTFS et DPAPI de Consolidation
02 pour envelopper la nouvelle génération, ajouter progression/annulation
hors fil graphique avec revalidation des droits, tester sur Windows hébergé
ou PC distinct avec défaillances avant/après publication. Ne passer au
premier démarrage ou à la distribution qu'après la qualification de
l'assemblage exact. Narrateur, zoom, participants et installateur restent
distincts.

## Historique et actions dans le même candidat

Les deux bilans restent le défaut. Un administrateur peut choisir et confirmer
une rétention entre 2 et 24 dans la même base chiffrée. Le changement et
l'éventuel retrait des anciens résumés forment une transaction; une révocation
avant commit annule les deux. La liste étendue compare toujours les derniers
deux bilans; un compteur changé ne signifie ni disparition d'un actif ni
usage cryptographique prouvé. Le diff historique par actif, distinct de ces
compteurs, reste à intégrer.

« Actions ciblées » ouvre le relevé déjà admis depuis le plan. Machine,
application, service et dépendance sont liés à l'observation exacte, sans
supposer qu'un composant local est utilisé. Les priorités, justifications,
responsables, échéances, dépendances et l'état déclaré se gèrent en session.
Un statut vérifié exige un vérificateur indépendant configuré, absent du
candidat actuel. Aucune écriture ou activation automatique et pas de
persistance de ce suivi à ce stade.

Contrôles Debian : 10 continuité, 15 historique (dont 5 sur SQLCipher réel),
16 régressions index/récupération (3 ignorées hors Windows), 8 suivi des actions
(dont une intégration SQLCipher réelle, identifiants stables FR/EN), et
5 contrôles du banc de distribution. Le premier passage historique échouait
sur `iterdump`, absent de la roue SQLCipher ; l'assertion a été rétablie par
lecture de toutes les lignes concernées. Le premier montage partiel de
régression manquait de trois imports indirects ; les blobs exacts ont été
récupérés sans changement du moteur. Les journaux sont conservés.
La tentative Tk/Xvfb isolée a été refusée à l'ouverture des sockets locaux
du cloud. La syntaxe et les contrats ont été contrôlés ; Narrateur, zoom
système, vrais dialogues et mesure humaine restent à qualifier.
