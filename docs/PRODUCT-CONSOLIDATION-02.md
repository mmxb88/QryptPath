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
