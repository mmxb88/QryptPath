# QryptPath R20 — contrôle d’abonnement du candidat MSP

**Qualification partielle, laboratoire privé.** Le candidat raccorde le serveur de
données MSP R3 à l'objet LocalAccess du processus. Il ne s’agit ni d’un
déploiement, ni de l’activation commerciale des offres. Aucune donnée du
registre local n’est supprimée, y compris en cas de refus d’abonnement.

| Fonction | Sans preuve à jour | Professional 29 CAD/mois | MSP 99 CAD/mois |
|---|---|---|---|
| Inventaire, registre, historique, rapports locaux existants hors ligne | Inchangés | Inchangés | Inchangés |
| Rapports gérés du portail R19 | Refus | Oui si éligible | Oui si éligible |
| Lecture d'organisation et CBOM dans le serveur candidat R20 | Refus | Refus | Lecteur mTLS enrôlé dans l’organisation |
| Dépôt de collecte et recherche du même reçu dans le serveur candidat R20 | Refus | Refus | Collecteur mTLS enrôlé et limité à son périmètre |
| Programmes de migration, écrans commerciaux Windows, groupe d’agents installables | Aucun nouveau raccordement R20 | Non qualifié commercialement | Non qualifié commercialement |

L’organisation est obtenue du registre de certificats authentifié, jamais
de la trame reçue ni de l’interface. La licence ne remplace pas le rôle.
Le serveur vérifie le droit avant les opérations ; il le revérifie après
construction du rapport, et juste avant l’écriture d’une collecte. La
composition est volontairement une injection en processus de l’objet
LocalAccess ; le vieux mode CLI serve sans ce cycle de vie est refusé dans
le candidat. Les copies historiques et les tâches R4 sont inchangées.

**Limite de concurrence :** registre et facturation sont distincts. Il
reste une fenêtre après la dernière vérification et avant le COMMIT
ou l’émission réseau. Ceci n’est pas une garantie atomique de non-publication
après toute révocation. Une opération déjà engagée n’est pas effacée,
et aucun abonnement expiré ni incident réseau n’efface les observations.
Pas de nouveau cache ni de nouveaux secrets locaux.

**Preuves et limites :** serveur MSP avec connexions mTLS 1.3 natives sur
Debian WSL2, certificats éphémères, rôles et données de collecte synthétiques,
preuves de facturation injectées par le banc. Le provider réel Stripe Test
a été qualifié au portail R19, non dans le même processus que le serveur
MSP dans ce lot. Aucun usage de Stripe en R20, Keycloak non exécuté.
Ni segmentation active, ni déploiement multi-machines Windows/Linux,
ni nouvelle distribution ou interface Windows dans ce lot.

**Anomalies R19 :** /usr/bin/time sur ce Debian est un fichier vide de
0 octet, mode 0644 et non géré par dpkg ; l’exécution est refusée. Origine
de l’apparition du fichier non établie. Aucun changement système.
Ce test utilise le chronomètre monotone et getrusage, sans dépendre du fichier.
Le ValueError du premier scénario n’était pas suffisamment instrumenté
pour être attribué rétrospectivement. Une passe R19 distincte a identifié
un refus légitime “stale or superseded reconciliation” après arrivée
d’un webhook véritable, et une nouvelle lecture a réussi. Le premier
KeyError de nettoyage ne comporte pas assez de contexte pour attribuer
le champ ; le remboursement et le nettoyage avaient été confirmés dans
une reprise séparée. Aucun rejeu de mutation.
