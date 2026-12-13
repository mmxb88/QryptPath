# Fonctionnalités / Capabilities

| Domaine / area | Disponible ou observé / available or observed | Limite / boundary |
| --- | --- | --- |
| Évaluation publiée / published evaluation | Planificateur source et pilote Windows distinct; inventaire et analyse hors ligne. [Portée exacte](WINDOWS-PILOT-EVALUATION.md). | Le pilote n’embarque pas automatiquement les ajouts de la revue. |
| Candidat Desktop / review Desktop | Tk x64 avec runtime privé de laboratoire; install, premier rapport, upgrade, rollback et retrait exercés sur un candidat précis. | Pas de nouveau téléchargement ni de Setup commercial signé. |
| TLS et SSH | Preuves déclarées/configurées/négociées séparées. TLS 1.3 local et observation native d’échanges classiques/hybrides et de signatures. | Pas de scan réseau ni d’inférence du groupe à partir du chiffrement. |
| ML-KEM et ML-DSA | Échange hybride X25519/ML-KEM et signature de négociation ML-DSA observés sur Debian/OpenSSL. | Une signature TLS ML-DSA n’implique pas une chaîne de certificats entièrement post-quantique. |
| PKI et AD CS | Chaînes et CRL vérifiées hors ligne en laboratoire; comparaison de manifestes AD CS signés. | Pas d’OCSP ni de lecture d’un annuaire réel dans cette qualification. |
| Graphe, CBOM et scénarios | Dépendances, annexes CycloneDX 1.6 et comparaison d’hypothèses. | Coûts ou preuves inconnus restent inconnus. Pas de migration automatique. |
| Offres / offers | Professional 29 CAD/mois; MSP 99 CAD/mois, **prévus / planned**. | Pas d’abonnement réel proposé; parcours WinForms–Keycloak–Stripe Test non qualifié de bout en bout. |

Pour les détails natifs et les limites propres à chaque lot, consulter la [branche publique de revue](https://github.com/mmxb88/QryptPath/tree/review/ub-qryptpath-tls-evidence-03).
