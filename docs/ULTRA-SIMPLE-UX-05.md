# ULTRA SIMPLE UX 05 — rapports et reprise sur la même base produit

Candidat de revue dérivé de la version UX04, non inclus dans le pilote téléchargeable. Aucun changement à RC02, af3ca15, au lancement Product Hunt ou au relais.

## Rapport professionnel

Le rapport décisionnel FR/EN reprend les sources, les compteurs cohérents avec leur couverture, les inconnues, les prochaines actions et leurs prérequis. Il ne revendique ni un score de sécurité ni un progrès non mesuré. Le rendu HTML ne charge aucun script, service ou ressource externe. Une annexe technique est facultative et le PDF n’est pas considéré qualifié par le rendu HTML.

L’export vers un fichier local est différent de l’aperçu et de la conservation chiffrée des résumés. Le fichier HTML est lisible en clair par un processus autorisé à lire son dossier privé : la restriction NTFS n’est pas du chiffrement de fichier et doit être signalée. Ne jamais sélectionner un répertoire public, synchronisé ou de partage comme destination discrète ; l’export doit indiquer le fichier et demander confirmation. Aucun transfert ni ouverture automatique.

## Reprise SQLCipher sous Windows

Les qualifications de ce lot doivent distinguer une restauration vers une nouvelle base du remplacement de la base active. Une base historique ouverte et contrôlée n’est ni plus récente ni autorisée à remplacer la base courante. Un refus de collision doit préserver les deux fichiers existants. Ne pas revendiquer de reprise sur une autre machine, un autre compte, une perte de clé ou d’état monotone externe à partir d’un test DPAPI effectué sous la même identité.

En cas d’interruption, une copie temporaire n’est jamais un fichier publié. La protection de la copie temporaire et sa suppression après une erreur contrôlée ne constituent ni un test physique de coupure, ni une garantie d’effacement physique. Ne supprimer aucune trace sur le poste habituel.

## Travaux de qualification distincts

- Conservation actuelle : deux derniers bilans. Une rétention plus longue doit faire l’objet d’une politique lisible, d’une modification autorisée et d’une qualification de migration. Les hausses de compteurs, les observations à revérifier et les actions déclarées terminées ne sont pas équivalentes.
- Seul le PC Windows habituel est visible. Pas de modification du zoom ou des paramètres d’accessibilité. Tester le Narrateur et le zoom système réel 100/150/200 % en session distincte autorisée. Une qualification clavier automatisée ne prouve pas ce que le Narrateur annonce.
- Voir [le protocole opérateur](ULTRA-SIMPLE-UX.md) pour comparer avec et sans QryptPath dans les mêmes conditions. Aucun participant, temps économisé ou taux d’erreur humaine n’est déclaré.

## Qualification réellement exécutée

[Windows Server 2022 x64, Python 3.12.10](https://github.com/mmxb88/QryptPath/actions/runs/49169724916/job/151257462633), source `4f956feb9e9f0f664a61cb816944dcf51fafd0e2` : **15/15 tests**, 10,356 s, sortie 0. [Premier essai](https://github.com/mmxb88/QryptPath/actions/runs/49169622415) : l’export passait, mais plusieurs sauvegardes s’arrêtaient avant la publication car une pragma SQLCipher Windows retournait la taille de page en chaîne. Le correctif exige une valeur décimale canonique et conserve le bornage ; aucune protection n’a été désactivée.

- **HTML FR/EN** : aperçu sans écriture ; export par un administrateur après confirmation du chemin exact, dans un dossier NTFS privé préexistant et distinct de l’index. Refus du mauvais périmètre et des collisions. Aucun envoi, navigateur ou partage automatique. Le HTML reste en clair dans ce dossier ; il ne s’agit pas d’un export chiffré. L’annexe facultative a passé le test du moteur de rendu ; pas de sélection opérateur intégrée dans ce lot. PDF et lecteur d’écran non qualifiés.
- **Sauvegarde et restauration** : le moteur natif a créé puis restauré une copie complète SQLCipher avec clés distinctes protégées par DPAPI, sous le même compte Windows, vers une autre base. Le test a retrouvé 25 observations, leurs 25 liens de provenance et les octets exacts de la source vérifiée ; la base active est restée à 26 observations. Un autre test a retrouvé les deux bilans sauvegardés sans modifier l’historique actif.
- **Refus vérifiés** : mauvaise clé, mauvais périmètre, sauvegarde altérée, destination déjà existante ou index actif comme cible. Une interruption injectée avant la publication n’a laissé aucun fichier restaurable annoncé et le répertoire de préparation a été nettoyé. Aucun test de coupure électrique ni de reprise après arrêt brutal du système.
- **Limites** : la récupération n’est pas encore un parcours graphique pour l’utilisateur. L’API exige la clé enveloppée appropriée ; elle ne l’exporte pas. Pas de restauration intermachine ou intercompte, ni de remplacement automatique ou de protection indépendante contre le retour arrière. L’historique visible conserve deux bilans. Aucun essai avec des opérateurs consentants.

SHA-256 : export `192197340a252f944f1a84ddc25fa961a725097c5485fa5a61f49bf99b2e7dbf` ; récupération `e0c71ecce8748250b3cd4faa5180067422d7806ad5f35b2a7f2aa8c6ccb8390f` ; rendu `6474678d095ed052f04a3e41c1b0cfcb7429ab47f6a965c17bd581690ddc74cc`.
