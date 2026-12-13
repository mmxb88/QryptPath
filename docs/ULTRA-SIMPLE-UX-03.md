# ULTRA SIMPLE UX 03 — même parcours, sources locales élargies

Candidat d'ingénierie, non inclus dans le paquet Windows publié. Il dérive d'ULTRA-SIMPLE-UX-02 et réutilise le même collecteur et le même écran. RC02, af3ca15, Product Hunt et le relais restent inchangés.

## Périmètre et limites

- Lecture locale explicite. Pas de réseau, de modification système, de remédiation, de découverte de postes, d'accès à une clé privée ou d'élévation des droits.
- Les inscriptions d'installateurs ne constituent pas un inventaire des applications effectivement exécutées. Les vues 32/64 bits peuvent se recouvrir ; aucun total unique d'applications n'est déduit.
- Un fichier présent sur disque n'est pas nécessairement chargé. Une bibliothèque chargée n'atteste pas une opération cryptographique, une session TLS, une décision de confiance ou une vulnérabilité. Aucun score artificiel.
- Le rapport en mémoire n'est pas un export. Pas d'écriture ou d'export automatique. Un futur export persistant exigera un choix séparé de la destination, une confirmation distincte, le contrôle du droit encore valide et une politique de protection du résultat.
- Le plan est consultatif. Les vérifications d'usage et de dépendance précèdent toute proposition de changement. Une source refusée ou non qualifiée reste signalée comme telle.

## Poste de Maher : contrôle préalable seulement

Windows 10 Famille x64, build 19045, 13 décembre 2026 à 16 h 47 Québec. Les vues du registre de désinstallation s'ouvrent en lecture seule (`OpenSubKey(path, false)`) : 8 inscriptions utilisateur, 52 machine 64 bits, 114 machine 32 bits. Aucun nom d'application, PID, paramètre client ou autre donnée privée n'a été collecté. Le poste avait 713 Mio de RAM libre ; aucun test du candidat, aucun changement ni installation n'y a été effectué.

## Critères encore indépendants

Le parcours assisté doit rester simple sans confondre le contrôle automatisé avec l'usage par des personnes. L'essai d'ergonomie doit suivre le [protocole des opérateurs](ULTRA-SIMPLE-UX.md) : consentement, durée et nombre d'interactions, usage clavier et lecteur d'écran, compréhension des inconnues. La latence d'une recherche indexée sur données synthétiques ne vaut pas qualification de la collecte sur un parc d'entreprise.

## Qualification Windows native

[Run final Windows Server 2022 x64, Python 3.12.10](https://github.com/mmxb88/QryptPath/actions/runs/49168508359/job/151253564316), source `ed3a1e4474b8c88df2ef1940bde317cd0ac045e2` : **29/29 tests**, 13,590 s, sortie 0.

- Collecte réelle : 3 entrées CA utilisateur, 554 entrées Root machine, 7 versions de fichiers système, 257 inscriptions lues dans la vue registre accessible (la couverture d'une autre source d'inscriptions demeure inconnue), 5 modules reconnus dans le seul processus QryptPath (deux de la liste non présents), une valeur FIPS configurée observée. Le compteur de métadonnées inconnues est de 184 ; il mélange les entrées indéterminées et un contrôle de source, ne représente pas 184 actifs. Le registre FIPS ne prouve aucune conformité.
- Sur l'index SQLCipher natif et jetable, 10 000 observations fictives préexistantes ; 51 recherches exactes (médiane 0,076 ms, p95 0,137 ms) par la couche de recherche, pas une mesure du temps de navigation utilisateur. Le même écran a ensuite lancé le scan natif, ouvert le rapport FR et laissé l'index inchangé : 0 mutation. Une révocation ferme l'index et efface le rapport.
- Sur ce scénario intégré, bilan accessible après **5,384 s**. Un second passage sur le même runner, sans cet index, a pris 0,781 s ; pas de SLA. Le plus long intervalle entre rappels Tk observé dans ce second passage était 32 ms.
- Sur le vrai Tk Windows, des événements Entrée, Espace, Tab, Maj+Tab et Échap ont vérifié consentement, navigation, ouverture du bilan et rejet d'une réponse tardive après annulation (fixture de synchronisation). Résolutions 1024×768 et 900×640, facteurs Tk 1,25×/1,50×. Lecteur d'écran, zoom Windows système et prise en main humaine non qualifiés.
- Le guide de migration classe les vérifications selon leurs dépendances : compléter les preuves, confirmer l'usage, relier service et bibliothèque, préparer la transition. Aucun déploiement, aucun changement automatique ni export persistant.

SHA-256 : interface `b5884fd2093e0608dbaa925bf9d032e7fe9a70b39390b57c82d18a23261e3be6` ; inventaire `4d05533c041c57c2ad62e4672994f34389f1de8ce8eaab7319783b3bd9bc6146` ; plan `4beac6a2038a6d25efaf6e0b83718252c85155edd0c2e594c60125dbb6e6e454`.
