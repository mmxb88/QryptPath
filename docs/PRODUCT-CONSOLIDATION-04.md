# PRODUCT-CONSOLIDATION-04 — candidat de revue

Continuation de [Consolidation 03](https://github.com/mmxb88/QryptPath/tree/174d233d87adba3914be8ed7cd30cbfd379f8fcd).
Aucun changement au pilote publié, à RC02, à af3ca15, à Product Hunt ou au relais.

- **Rotation :** copie sans écraser la base active. Une génération Windows
  NTFS est publiée dans un dossier distinct avec clé protégée par DPAPI,
  jamais activée. Une vérification exige le reçu attendu conservé en dehors
  du dossier. Une erreur tardive est réconciliée ; jamais de relance ou
  substitution automatique. Coupure électrique et migration cross-host
  restent non qualifiées.
- **Autorité :** SQLite signe sa tête monotone sur défi frais avec clé
  Ed25519 d'un processus séparé. Vérification du prédécesseur, refus de
  concurrence incohérente, récupération du résultat après perte d'accusé.
  Même utilisateur et hôte dans le labo : ni isolement système de
  production, ni stockage externe résistant au rollback, ni activation du
  produit ne sont prouvés. En cas d'indisponibilité, aucune activation.
- **Actions :** stockage chiffré, reprise après réouverture, métadonnées et
  références de preuves conservées dans le périmètre exact. Une déclaration
  ne devient pas « vérifiée » faute de validation indépendante fraîche.
- **Historique par actif :** identifiants stables dans le même périmètre
  organisation/parc/machine, modifications et liens de provenance séparés.
  Une observation qui n'est plus là devient inconnue. Une suppression
  confirmée exige une source indépendante encore non intégrée. Capture
  explicite avec conservation bornée ; API de revue, pas de nouveau
  collecteur automatique ou d'écran déjà qualifié.
- **Fluidité :** la rotation expérimentale peut disposer d'une connexion
  Windows propre sur un fil de travail avec garde de session. Cette API
  signale progression et annulation sans prétendre annuler une publication
  déjà acquise. L'assistant actuel conserve sa limite de 16 Mio et les
  vérifications de révocation. Le banc n'est pas une qualification
  des gros volumes en interface.
- **Distribution :** assembler le payload interne et son SBOM ; ni nouveau
  Setup, ni droits de redistribution, ni installateur signé ne sont
  admis. Les contrôles de Narrateur, du zoom système et des utilisateurs
  consentants ne sont pas dérivés des scénarios Tk automatisés.

## Qualification du candidat combiné

La matrice de revue relance les suites Windows et Linux sur la même révision, sur runners standard du dépôt public. Le premier passage local Debian a exécuté 51 contrôles réussis et ignoré 9 réservés à Windows. Ces nombres ne remplacent pas les journaux GitHub. Aucune mise en production ni essai sur données réelles.
