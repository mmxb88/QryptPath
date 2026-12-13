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

## Résultats vérifiés

[GitHub Actions Windows Server 2022 x64 / Python 3.12.10](https://github.com/mmxb88/QryptPath/actions/runs/49169028278/job/151255234987), commit `eff78ae8085f21f79b9a3c1db8e6ece7ef543e57` : **21/21 tests**, 13,933 s, sortie 0.

- Deux collectes réelles depuis le bouton Analyser. Lire le rapport puis renoncer à le conserver n'écrit aucune observation. Deux autorisations explicites produisent deux résumés comparables, visibles après réouverture de l'index SQLCipher sur NTFS avec DPAPI. Une session de lecture peut consulter ces résumés mais ne peut pas écrire. Révoquer le droit ferme l'index et efface le résultat affiché.
- Dix tests transactionnels avec SQLite en mémoire complètent le test natif ; ils couvrent séparation des organisations, limites, non-persistence de données brutes, refus d'un schéma inattendu, rétention et révocation autour du commit. La rétention de deux lignes accessibles ne constitue pas un effacement physique des pages ni une garantie contre l'administrateur du poste. Une révocation après commit empêche l'affichage, sans annuler rétroactivement une transaction autorisée.
- 51 recherches exactes sur 10 000 observations fictives chiffrées : médiane 0,099 ms, p95 0,164 ms, côté moteur et sur un seul runner. Il ne s'agit pas d'une mesure de saisie humaine, ni d'une indexation de données d'entreprise.
- Deux tests du moteur de rapport HTML en mémoire : titres bilingues, recommandations structurées et aucune inclusion des données privées du scénario. **L'export persistant n'est pas activé**. La sauvegarde Windows est encore refusée par l'adaptateur et la restauration depuis une sauvegarde n'a pas été qualifiée ; réouvrir l'index n'est pas restaurer une copie. Les preuves de sauvegarde Linux antérieures ne sont pas transposables.
- La suite repasse les scénarios clavier, annulation et révocation. Aucune qualification de Narrateur, de zoom Windows système, de lecture par de vrais opérateurs ni de mise en production.

SHA-256 : interface `dc3fbae9e4087a56222bef7f3e6d873b07d71226529a07d2b4b0fad039bc7d24` ; historique `8e0f8e6dfe7129f524ef5b4d2c9cd6ca40f5d1f0366cd1607e2b6d458a88b480` ; moteur de rapport `f47219610efc863f05c94eac69880a25eee9766b92a4e85147a2c74cfb7f3793`.
