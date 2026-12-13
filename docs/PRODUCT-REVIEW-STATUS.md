# Versions et limites / Versions and boundaries

- **Disponible / Available:** [documentation du pilote Windows](WINDOWS-PILOT-EVALUATION.md), [guide MSP](MSP-EVALUATION-PATH.md) et [évaluation source](QUICKSTART-CLI.md).
- **En revue / In review:** [sources du candidat](https://github.com/mmxb88/QryptPath/tree/review/ub-qryptpath-tls-evidence-03), [rapport de qualification](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/release-candidate-01/QUALIFICATION.md) et [démonstration fictive FR/EN](https://github.com/mmxb88/QryptPath/blob/1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3/docs/release-candidate-01/README.fr.md). Les travaux de validation et les nouveaux binaires restent distincts du pilote publié.
- **Recherche / Research:** [état historique de la documentation principale](https://github.com/mmxb88/QryptPath/blob/b451ca1cfeb28a457bc4f57994432630c0c30856/README.md). Une expérimentation ne remplace pas un essai du produit distribué.
- **Prévu / Planned:** les deux offres commerciales restent séparées de la démonstration. Aucune souscription ni promesse de production.

La provenance Git identifie des sources. Un SHA-256 vérifie des octets. Seule une signature d’éditeur vérifiée concerne l’identité du signataire du binaire.

## Écart entre les sources et l’installateur / Source and installer boundary

La [revue des preuves SSH](https://github.com/mmxb88/QryptPath/blob/af3ca152cc8eb01f7e1c69bd726691cf3d02935c/docs/SSH-DESKTOP-01.md) est accessible dans le Desktop de la branche de revue. Elle n’est pas incluse dans le ZIP pilote ni dans le Setup basé sur `672318b`. Le banc graphique utilise un fichier local de démonstration : il ne lance pas SSH et n’atteste aucune négociation distante.

[Offline SSH evidence review](https://github.com/mmxb88/QryptPath/blob/af3ca152cc8eb01f7e1c69bd726691cf3d02935c/docs/SSH-DESKTOP-01.md) is in the Desktop review branch. It is not part of the pilot ZIP or the installer built from `672318b`. The native GUI test uses a local sample and does not attest to a remote negotiation.
