# R22 — ordre local entre révocation et COMMIT MSP

Le reçu d'inventaire, le registre MSP et la preuve commerciale doivent désormais
être dans le même fichier SQLite pour le serveur de ce candidat. Le lanceur
refuse deux domaines séparés ; il n'y a pas de migration automatique. L'offre
et le rôle restent distincts ; l'organisation est déduite du certificat et de
son inscription serveur, jamais du contenu de la requête.

Chaque organisation a sa génération persistante dans sa ligne de
réconciliation. L'insertion d'un nouvel événement vérifié invalide les
générations du compte dans la même transaction SQLite. Un doublon ne déclenche
aucune mise à jour. En l'absence d'une correspondance d'autorité de l'événement
vers l'organisation au moment de sa réception, tous les locataires liés au
compte sont invalidés séparément jusqu'à réconciliation. Cela peut suspendre
temporairement une organisation non touchée. La réception ne crée pas de droit.

Un writer réserve le fichier par BEGIN IMMEDIATE avant d'autoriser l'écriture.
Il lit l'état et la génération dans cette connexion puis revérifie la même
génération avant de publier la ligne scellée. Le COMMIT est le point
d'engagement local. Une invalidation déjà engagée empêche l'écriture ; une
invalidation concurrente bloquée par le writer s'ordonne après le COMMIT.
Le retour avant accusé ne prouve pas que l'écriture a été annulée : le reçu du
même identifiant doit être interrogé, sans répétition automatique de la mutation.

Le serveur vérifie les droits avant et après la construction du rapport.
La révocation pendant une émission n'est pas atomique et ne rétracte pas les
octets remis au réseau. Aucune atomicité avec Stripe (ni avec l'instant de
création fournisseur d'un événement) n'est revendiquée. La même base stocke
maintenant le registre scellé et les métadonnées commerciales du labo ; pas de
nouveau chiffrement de ces métadonnées dans ce lot. Déploiement et reprise
d'anciennes bases doivent être qualifiés séparément avant usage commercial.

Dans ce lot : WSL2 natif, vrai socket mTLS, événements signés synthétiques,
SIGKILL après UPDATE avant COMMIT et après COMMIT avant retour du banc.
Le redémarrage logique du serveur reste fermé ; le SIGKILL vise le processus
writer de laboratoire exécutant le vrai dispatch, pas un installateur ni tout
le service Stripe. Aucune utilisation Stripe dans R22. Keycloak/Desktop,
nouvelle collecte, segmentation active, émission réseau interrompue et
production ne sont pas qualifiés. R4 et planificateur préservés.
