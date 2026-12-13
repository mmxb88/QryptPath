# PRODUCT-CONSOLIDATION-02 — reprise portable en laboratoire et rapports

Lignée unique de Consolidation 01. RC02, af3ca15, Product Hunt, le pilote distribué et le relais restent séparés et inchangés.

## Récupération et garde

La copie SQLCipher est chiffrée avec une nouvelle clé de récupération de 32 octets ; la clé DPAPI de l’index d’origine n’est pas exportée. Le poste de destination utilise temporairement la clé de récupération pour lire la copie et génère une autre clé, protégée par sa propre DPAPI pour la base restaurée. La base active n’est jamais remplacée ni activée par la restauration.

La reprise portable est **réservée au banc**. Avant toute activation réelle, établir et faire approuver les responsables de garde, le canal séparé pour la clé, la récupération en cas de perte, la révocation et la procédure de vérification indépendante du jeu de sauvegarde. Une clé de récupération donne accès à la copie correspondante ; elle ne constitue pas une attestation de sa provenance ou de sa fraîcheur. Le test à deux runners n’utilise qu’une clé de fixture volontairement publique et des données fictives. Aucun secret de compte Windows ne figure dans l’artefact.

L’assistant de reprise de l’application exige un administrateur déjà admis et une capacité Windows préconfigurée par l’hôte. Il permet de sauvegarder et de vérifier puis de restaurer en nouvelle copie sous la même identité Windows, avec confirmation. Il n’affiche ni clé ni format interne ; il ne débloque pas la reprise portable. Les opérations de l’assistant de laboratoire restent bornées à une petite base pour ne pas qualifier abusivement la fluidité des gros travaux.

## PDF et aperçu

Le PDF FR/EN reprend le contenu approuvé du rapport, avec annexe optionnelle et mise en page paginée hors ligne. L’aperçu dans l’application est celui du **contenu** ; il ne démarre aucun visualiseur externe. Le fichier écrit après consentement est en clair dans un dossier NTFS privé, comme l’HTML. Il ne remplace pas un fichier existant, n’est pas ouvert ni envoyé automatiquement. Le moteur PDF optionnel est admis à une version déterminée.

## Continuité et prochaine qualification

Les observations confirmées, les variations de compteurs et les inconnues doivent rester distinctes. Ce lot ne prolonge pas encore la rétention au-delà de deux résumés ni n’intègre le suivi des responsables, échéances ou preuves de réalisation. Rotation de la clé active, migrations coordonnées, retour arrière protégé, essais humains consentants, Narrateur et zoom Windows réel restent des gates distincts. Les deux runners hébergés ne constituent ni un essai sur le PC de Maher, ni une qualification de l’installateur professionnel.

## Conditions d’admission du futur installateur

1. Candidat reproductible sur Windows x64 vierge autorisé, avec versions embarquées traçables, SBOM et notices de redistribution ; chaîne de signature examinée séparément.
2. Installation, premier lancement sans terminal, mise à niveau, rollback et désinstallation sous des droits ordinaires ; confirmer que base, certificats, association des clés et données utilisateur ne sont ni déplacés, ni supprimés, ni remplacés sans décision.
3. Reconnaître une sauvegarde irrécupérable sans affecter le service actif ; conserver un espace de restauration distinct, vérifier les preuves, puis exiger une autre décision pour une éventuelle activation. Prouver le retour arrière opérationnel, pas seulement l’ouverture d’une ancienne base.
4. Politique de garde et de réponse à perte ou compromission validée par le propriétaire, deux rôles autorisés pour le cas entreprise si requis, tests de reprise avant et après publication et d’échec sur mauvais périmètre.
5. Parcours clavier sous Narrateur et zoom Windows réel 100/150/200 %, rapports vérifiés sur des scénarios de travail représentatifs avec utilisateurs consentants. Aucun chiffrement supposé pour les rapports HTML et PDF lisibles.

Le mécanisme de récupération de laboratoire n’accepte au produit aucune nouvelle politique de garde. Les choix à comparer avant activation sont une clé de secours hors machine détenue par le propriétaire et, pour une organisation, un coffre approuvé avec séparation des rôles. Le fichier sauvegardé et le facteur de récupération ne doivent pas emprunter le même canal. Perte du seul facteur de secours : la reprise portable peut devenir impossible.

## Résultats exécutés sur la révision commune

[Run consolidé 49173089265](https://github.com/mmxb88/QryptPath/actions/runs/49173089265), source `b48061dee7b9ee8b5487721af21ef9fb6fa0349d` : **65 contrôles Windows et 46 Linux réussis**, un test DPAPI ignoré sous Linux, plus **deux jobs natifs de transfert** réussis. Le premier essai a refusé de qualifier deux jobs du même profil Windows qui présentaient le même identifiant apparent. La seconde passe a conservé le contrôle et vérifié deux installations distinctes.

- [Source Windows 2022, build 20348](https://github.com/mmxb88/QryptPath/actions/runs/49173089265/job/151268214483) vers [destination Windows 2025, build 26100](https://github.com/mmxb88/QryptPath/actions/runs/49173089265/job/151268342200). Deux empreintes d’environnement distinctes observées. Seuls un index chiffré fictif et son manifeste ont été transférés ; aucun blob DPAPI d’origine ni donnée de client. Restauration vérifiée : deux observations avec provenance et octets de source, une relation de dépendance de fixture, deux bilans ; base active de destination inchangée. Mauvaise clé, mauvaise organisation, copie altérée et collision refusées. Le facteur de récupération est une valeur publique dédiée au jeu fictif : ce test valide la séparation de l’ancien compte, pas une politique de garde de secrets réels.
- [Windows/Tk/NTFS](https://github.com/mmxb88/QryptPath/actions/runs/49173089265/job/151268214201) : assistant administrateur de sauvegarde, vérification et restauration **même compte** avec contrôle clavier ; la reprise portable ne s’affiche pas comme ouverte. Côté PDF, aperçu et annulation n’écrivent rien ; confirmation FR avec annexe écrit un seul PDF dans le dossier privé. Le scénario d’arrêt réel avant publication hérité de Consolidation 01 repasse. Aucun nouvel arrêt brutal après publication.
- [Suite Linux](https://github.com/mmxb88/QryptPath/actions/runs/49173089265/job/151268214418) : rapport PDF FR/EN multipage, limites de taille et de pagination, aucun lien, pièce jointe, secret injecté ni identifiant dans le PDF. Les deux exemples de deux pages ont aussi été examinés dans leur rendu Poppler cloud. Leur mise en page ne prouve pas la conformité lecteur d’écran ou PDF/UA. Le lock de qualification [épingle les roues](../tests/requirements-pdf-consol02.txt) de [ReportLab](https://pypi.org/project/reportlab/4.4.9/), [Pillow](https://pypi.org/project/pillow/13.0.0/), [charset-normalizer](https://pypi.org/project/charset-normalizer/3.5.3/) et [pypdf](https://pypi.org/project/pypdf/6.21.4/). Ce n’est pas une autorisation de les redistribuer avec le pilote.

SHA-256 des modules : portable `d8af116511de3c591124200381924844f4d1550ddcc10f33c89580c844fed75e` ; PDF `78f6e0b4b3869ae26aea231886c81014e6ee0be4cc1e4c85199a1946d1331cce` ; interface `fe52fc7485d61edc398cb5cc35d41b696b900e68c78af668b866990e24416cba`.
