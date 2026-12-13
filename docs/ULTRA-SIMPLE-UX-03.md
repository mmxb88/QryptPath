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
