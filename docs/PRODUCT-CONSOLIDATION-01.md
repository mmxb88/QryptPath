# PRODUCT-CONSOLIDATION-01 — carte des sources et qualification

Candidat de revue QryptPath. Pas de nouveau binaire publié. RC02, af3ca15, Product Hunt et le relais sont préservés.

## Filiation contrôlée

Base publique de travail : `63fb04fd03361975d74ba11e33305f7305955ab4` (voir tableau pour l’objet exact). Les lots Quality et UX retenus sont déjà ancêtres du candidat. `main` et `gh-pages` sont des lignes de présentation/édition distinctes, pas des branches à fusionner dans le moteur. Les différences sont contrôlées à partir des références Git exactes, sans intégrer à nouveau les ancêtres. Les compteurs Git sont relatifs aux pointes relevées, pas aux seuls fichiers produits.

| Référence lue | Objet exact | Relation de la base par rapport à cette référence | Commits en avance / en retard |
|---|---|---|---|
| `main` | `5152e510982613f121a8f357e1da276739fad877` | diverged | 1838 / 80 |
| `gh-pages` | `0b74104bc29012dabfcc2d67a2befc80ce3afb1a` | diverged | 1838 / 66 |
| `review/product-quality-linux` | `76b518e91ca7a56d7ff1fece91f3d18fe2587252` | ahead | 23 / 0 |
| `review/product-quality-05` | `7833472a552503239c721699653e3cec6064729d` | ahead | 13 / 0 |
| `review/ultra-simple-ux` | `76837eef7c2e2ad4406759219793b2b1feb540a7` | ahead | 10 / 0 |
| `review/ultra-simple-ux-02` | `8564d4040a0ea015b9b16f33ba307e68cfe0c3d3` | ahead | 8 / 0 |
| `review/ultra-simple-ux-03` | `d4bd155188377280298a32462280e89a711d793b` | ahead | 5 / 0 |
| `review/ultra-simple-ux-04` | `9ddaff86261e0b565da2eb768f80bd40ba17e2be` | ahead | 3 / 0 |
| `review/ultra-simple-ux-05` | `63fb04fd03361975d74ba11e33305f7305955ab4` | identical | 0 / 0 |
| `af3ca15` | `af3ca152cc8eb01f7e1c69bd726691cf3d02935c` | ahead | 40 / 0 |

## Composants retenus et limites

| Parcours | Origine et dépendances | Portée |
|---|---|---|
| Analyse guidée et comparaison | UX01–UX04 ; Windows PowerShell en lecture seule sur sources fixes, Tk 8.6, SQLCipher x64 et DPAPI | Bilan en mémoire par défaut, conservation sous rôle admin et avec accord distinct. |
| Inventaire, décisions fondées sur les preuves | Product Quality 03–05 ; collecte de métadonnées et index d'organisation, SQLCipher 4 ; pas de repli en clair | L'observation d'un certificat ou d'un module ne prouve pas l'usage d'un service. |
| Rapports et sauvegarde | UX05 ; HTML sans réseau, dossier NTFS privé, copie SQLCipher autonome, clés enveloppées DPAPI de même compte | Pas de PDF qualifié, de restauration intermachine, ni d'autorité indépendante anti-retour arrière. |
| Linux | Même révision du code partagé, Ubuntu réel, SQLCipher 4 et affichage Tk virtuel natif | Les tests Linux ne qualifient ni DPAPI, ni NTFS, ni le setup Windows. |
| Chaîne de distribution | Pilote déjà publié, candidat RC02 et revue intégrée demeurent trois profils distincts | Le présent lot ne remplace ni le pilote ni RC02. |

Le workflow de qualification se déclenche pour **tout push sur la branche intégrée**, et peut être déclenché manuellement sur cette branche. Il n'utilise pas de filtre de chemins : une modification dans une dépendance commune ou la documentation peut déclencher les deux suites. Les droits Actions sont en lecture seule ; pas de job de livraison ni de secret client. Les pilotes SQLCipher de test sont épinglés par empreinte, chargés sur runners jetables et non redistribués.

## Tests exclus et décision

Le PC usuel ne convient pas aux réglages Narrateur/zoom ni à une restauration destructrice. Aucune session Windows distincte autorisée ni participant consentant n'a été fourni pour ces scénarios. Aucun résultat d'ergonomie humaine, démarrage Windows propre, transport public, compatibilité économique ou niveau de production n'est déduit des tests CI. Utiliser le [protocole des opérateurs](ULTRA-SIMPLE-UX.md) séparément.
