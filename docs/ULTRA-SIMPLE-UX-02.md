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

## Décisions proposées

Le bilan sépare les observations, les métadonnées inconnues, les fichiers absents et les sources non prises en charge ou refusées. Une absence de lecture ne vaut pas absence d'exposition. Le plan guide successivement vers la réduction des inconnues, la confirmation de l'usage effectif et, si des certificats déclarent des clés classiques, la préparation d'une transition après confirmation. Il n'affirme ni une vulnérabilité CVE, ni l'usage actif d'une bibliothèque, ni une chaîne ou révocation vérifiée. Voir le [contrat de collecte](UX02-LOCAL-INVENTORY.md).

## Qualification native vérifiée

[GitHub Actions Windows Server 2022 x64 / Python 3.12.10](https://github.com/mmxb88/QryptPath/actions/runs/49167396076/job/151250016408), révision `cb4d11ab9455f9ea8601f266905c62ee6f63fee2` : **16/16 tests**, 8,682 s, sortie 0. Les contrôles natifs incluent lancement par le widget Tk et deux magasins Windows réellement lus. Les tests d'annulation et de révocation pendant le travail injectent un retour tardif déterministe ; le scénario natif distinct vérifie aussi l'effacement du rapport déjà ouvert.

- Collecteur natif : 3 entrées d'intermédiaires CurrentUser, 554 entrées de racines LocalMachine, 7 bibliothèques prédéfinies. Total de 564 occurrences : 381 identifiées dans le périmètre métadonnées, 183 à classification incomplète. Aucun refus ni source non prise en charge sur ce runner. Ce ne sont ni 564 composants actifs ni un résultat sur le poste utilisateur.
- Parcours après consentement : un déclenchement Analyser, une interaction pour l'aperçu du rapport. Le parcours automatisé a pris **5,594 s** entre Analyser et la disponibilité du rapport ; 271 rappels Tk pendant cette période, intervalle maximum **32,0 ms**. Cette mesure unique ne représente ni un SLA ni le temps d'un utilisateur.
- Contrôles ciblés à 1024×768 et 900×640, facteurs de mise à l'échelle Tk 1,25× et 1,50×, focus obtenu sur trois contrôles. Cela ne qualifie pas le zoom système complet, un parcours clavier exhaustif ou un lecteur d'écran.
- Le test synthétique d'affichage borne une projection de 100 030 entrées de couverture : pas d'ingestion réelle de 100 000 actifs, pas de benchmark large de collecte. Aucun test avec opérateur humain, aucun raccordement au pilote public.

SHA-256 : interface `3d569d567ce80c9c3154f8a2d58edc8f311e5ef67efc36020a164001bd3a8833` ; collecte `9026db324ac73a421e79ef55f3daf74898b3538d82489f06d7c7c47cb9cdefe3` ; plan `1f1f0fff075c4edf7876027367be72f2fd0e44011d1fb5f96a1f2d72486684d0`. La protection de RC02, af3ca15, Product Hunt et du relais est inchangée.
