# ULTRA SIMPLE UX 04 — conserver et comparer sans quitter l’analyse

Ce lot prolonge le parcours guidé Windows. La première analyse produit toujours son rapport en mémoire. La conservation est une décision à part : **Conserver** ouvre une confirmation, et seul un droit d’écriture déjà présent permet de valider. Refuser la conservation ne bloque pas la lecture du rapport. Aucune élévation de droits, aucune modification système ni action d’infrastructure automatique.

L’historique conserve les deux derniers résumés de sources dans le même index SQLCipher Windows que le candidat, avec sa protection DPAPI et NTFS. Pas d’identifiants de certificats, noms d’applications, chemins, clés, PID ou données d’autres organisations dans ces résumés. Consulter l’historique est possible avec un droit de lecture déjà autorisé.

## Lire les différences

- Une source lisible avec un compteur supérieur est une hausse mesurée d’un compteur, pas la preuve qu’un actif précis a été ajouté.
- Une source devenue inconnue, absente du périmètre ou illisible ne produit pas d’actifs faussement « supprimés ».
- Les plans distinguent les recommandations d’usage réel et de vérification des dépendances des actions de transition. Pas de pourcentage de posture ou de migration calculé sans preuve.
- L’aperçu FR/EN est local. Le moteur de rapport HTML en mémoire encode les deux langues et n’effectue ni écriture, ni export, ni appel réseau. L’export persistant et le rétablissement depuis une sauvegarde Windows restent distincts du simple réaccès à l’index après fermeture.

## Poste usuel et accessibilité

Contrôle passif effectué le 13 décembre 2026 à 16 h 52 Québec : PC usuel Windows 10 x64 build 19045, 480 Mio libres ; composants UI Automation, Narrateur et Loupe présents mais non lancés. Aucun réglage personnel lu ni modifié. La qualification assistive exige une session interactive distincte et autorisée, un lecteur d’écran qui annonce effectivement l’interface et le zoom système Windows (100/150/200 %). Une suite Tk automatisée ne les remplace pas. Aucun résultat utilisateur humain annoncé ; voir [le protocole opérateur](ULTRA-SIMPLE-UX.md).

RC02, af3ca15, Product Hunt et le relais sont préservés. Aucun binaire publié ni fusion dans main.
