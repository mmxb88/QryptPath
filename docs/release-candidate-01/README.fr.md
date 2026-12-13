# QryptPath — première évaluation MSP, candidat de revue

Travaillez sur la branche de revue depuis une copie séparée. Cette fiche décrit une évaluation **hors ligne avec un seul opérateur**, pas un service commercial ni une release signée. L'inventaire fourni est fictif. Ne saisissez ni identifiants, ni données client, ni clés privées.

1. Depuis la racine de la copie source, ouvrez le planificateur avec `python -m qryptpath.offline_planner` en utilisant un Python de test avec Tk. Ceci teste les sources; ce n'est pas la procédure d'un Setup distribué.
2. Sélectionnez `examples/release-candidate-01/msp-fictional.csv` et le périmètre `demo-only`. Posez les hypothèses de scénario à 60 et 180 mois, confirmez le périmètre puis lancez l'analyse. Ces horizons sont des hypothèses, pas une prévision.
3. Vérifiez le lien de dépendance entre l'autorité et la passerelle, l'actif à algorithme inconnu et la séparation entre inventaire et observation vérifiée. Évaluez d'abord les preuves manquantes. Un algorithme annoncé n'autorise aucune migration.
4. Exportez un rapport HTML dans un nouveau fichier privé en confirmant qu'il sera en clair. Ouvrez-le hors ligne. Le rapport doit contenir les cinq actifs; ne le publiez pas. Faites la même lecture en anglais pour une remise bilingue.
5. Pour une démonstration PKI ou TLS indépendante, utilisez uniquement des certificats de laboratoire et la boucle locale décrits dans la documentation technique. L'annexe CBOM a son propre écran et son propre consentement. Aucun groupe, aucune chaîne de confiance ni aucune révocation ne sont déduits d'un inventaire fictif.

Évaluez si les dépendances, les inconnues et la prochaine vérification sont compréhensibles. Un test réussi avec des données fictives ne valide ni les droits multi-organisations d'un serveur, ni Stripe, ni un déploiement.

## Critères de distribution

Le Setup Windows x64 doit être qualifié avec sa propre version de Python, Tk et crypto. Toute distribution devra inventorier chaque composant, fournir les licences applicables et distinguer SHA-256 (intégrité), révision Git (traçabilité) et signature Authenticode (éditeur). Ce dossier source ne contient ni runtime, ni installateur, ni attestation de signature. Les éléments non qualifiés restent hors distribution. Voir [guide anglais](README.en.md) et [état de qualification](QUALIFICATION.md).
