# QryptPath — ULTRA SIMPLE UX 02 : analyse native locale

Cette étape ajoute un parcours d'analyse séparé : lire les sources Windows explicitement affichées, classer uniquement les propriétés observables et proposer des actions. Ce lot n'ajoute ni déploiement ni remédiation automatique. Une détection locale n'est pas une attestation d'un service distant ni une preuve d'usage effectif d'un algorithme.

## Limites du périmètre

- Pas de clé privée, de réseau, de modification du magasin Windows, de privilège supplémentaire ou de scan d'autres postes. La présence d'un certificat public ne démontre ni sa chaîne active ni sa révocation.
- Une valeur inconnue, une source non accessible et un relevé incomplet ne doivent jamais être présentés comme zéro risque. Les propositions restent dans le périmètre collecté et séparent problème, importance, action et vérification.
- L'annulation n'efface pas de données historiques et ne doit jamais publier un bilan partiel d'une opération annulée. L'interface doit écarter les réponses arrivées après une annulation, un changement d'organisation ou une révocation.
- Les résultats locaux n'ont pas besoin d'une connexion externe, d'un terminal, d'une sélection d'algorithmes ou d'une configuration cryptographique avancée. L'aperçu de rapport n'est pas un export persistant.

## Vérification passive du poste usuel

Windows 10 Famille x64 10.0.19045, 13 décembre 2026 à 16 h 36 Québec, session Windows déjà ouverte. Lecture .NET X509Store en `CurrentUser`, `ReadOnly | OpenExistingOnly` : 64 entrées Root (41,771 ms) et 29 entrées intermédiaires CA (12,034 ms). Mesure ponctuelle ouverture/décompte, pas un décompte d'objets uniques, ni une qualification UI ou du moteur. Aucun identifiant de certificat, clé privée, fichier, réseau, ou changement sur le poste. Il disposait de 612 Mio libres ; le parcours candidat est qualifié séparément sur runner Windows jetable.

## Simplicité transversale : critères de reprise

| Parcours | Comportement à vérifier avant annonce |
|---|---|
| Installation | Un seul flux guidé avec prérequis vérifiés ; aucune modification ou exception aux protections sans accord. Tester sur une machine autorisée distincte. |
| Connexion et organisations | Bouton explicite, organisation visible, périmètre borné, effacement de l'ancienne vue après changement. Pas de qualification Desktop–Keycloak–Stripe déduite des tests locaux. |
| Sauvegardes | Résumer cible et accès, expliquer chiffrement/récupération, obtenir un accord avant écriture, rejeter un ancien état incohérent. |
| Rapports | Bilan lisible, accès en une interaction après l'analyse, provenance et inconnues visibles, aucun export automatique. |
| Accessibilité | Parcours clavier complet, focus, erreurs lisibles, contraste, haute résolution/zoom et mesures sur vrais postes. |

Utiliser le [protocole opérateur](ULTRA-SIMPLE-UX.md) pour mesurer avec des personnes consentantes. Ne pas confondre le temps d'un test graphique automatisé avec la compréhension, ni une charge artificielle avec un déploiement d'entreprise. Aucun participant ni résultat humain ne sont consignés dans ce lot.
