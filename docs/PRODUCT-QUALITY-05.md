# PRODUCT-QUALITY-05 — bilan de laboratoire / lab report

## Candidat Windows / Windows candidate

Sur Windows Server 2022 x64 hébergé, les [4 contrôles natifs et le test graphique Tk](https://github.com/mmxb88/QryptPath/actions/runs/49165521893/job/151244017427) ont réussi au commit `67bad1aca493f723f433b784a839b55474f8eeb1`. Le moteur chargé : SQLCipher 4.20.0, SQLite 3.54.1, extension `_sqlite3.cp312-win_amd64.pyd` (SHA-256 `9849427bfd9c297aa64417f240d6ecee52ebe12e05712866a5b2f09bc44a0fd7`). Des vérifications NTFS, DPAPI et de refus de clé incorrecte ont été exécutées. L’interface Tk relie inventaire, décision, preuve et aperçu FR/EN ; après changement de génération du droit, la vue est effacée et l’index fermé. Ce dernier contrôle utilise un droit de laboratoire, pas une session Keycloak de bout en bout.

Hosted native Windows with a real encrypted backing store and Tk interaction. This is a separate candidate, not the Windows installer, WinForms billing flow, RC02, or a production rollout. Windows backup/restore, key rotation and protection against local administrators are not qualified by this run.

## Identité / Identity

[Keycloak 26.6.3](https://github.com/mmxb88/QryptPath/actions/runs/49165699274/job/151244590039) a passé les douze marqueurs documentés : deux organisations de test admises dans leurs périmètres ; refus de l’autre organisation, du rôle, de l’audience, de l’émetteur ou de la signature incorrects ; jeton manquant, expiré ou révoqué refusé ; désactivation et indisponibilité de l’émetteur refusées. L’alerte précédant ce succès donnait `missing subject` : le banc ne chargeait pas le scope `basic` qui fournit `sub` ([documentation Keycloak](https://www.keycloak.org/docs/26.5.7/upgrading/)). Correction du banc au commit `9ae2b9e6098928e79cafacc945039bc5ef2069f7`, sans accepter de jeton sans sujet. Le scénario utilise des comptes jetables et un fournisseur réel sur boucle locale, sans PKCE, HTTPS de production ou intégration Keycloak–Desktop–Stripe.

## Interopérabilité / Interoperability

[CBOMkit 2.5](https://github.com/mmxb88/QryptPath/actions/runs/49165020270/job/151242397752) a importé et restitué deux révisions via son API native, 7 puis 8 composants, avec 5 références communes, deux retirées et trois ajoutées. Chaque document contenait deux relations de dépendance, construites par le banc. Une information inconnue est restée inconnue. Cela ne constitue pas une preuve d’ingestion de toutes les relations du logiciel.

## Performance et provenance / Performance and provenance

- [Million d’observations, même runner](https://github.com/mmxb88/QryptPath/actions/runs/49163194822/job/151236662402) : 91,756 s avec SQLite 3.45.1 ; 461,817 s avec SQLCipher 4.20.0 / SQLite 3.54.1. Les 1 015 000 liens de provenance sont conservés. Charges et unités détaillées dans les mesures jointes. Les données sont artificielles et les moteurs sont exécutés réellement.
- [Transactions groupées](https://github.com/mmxb88/QryptPath/actions/runs/49164967916/job/151242230133) : médiane 8,578 s → 8,083 s sur 10 000 entrées ; 10 300 liens aux deux étapes. Taille WAL mesurée avant checkpoint : ~4,98 → 5,53 Mo. Les transactions restent durables et les contrôles de périmètre restent actifs.
- [Profil comparatif](https://github.com/mmxb88/QryptPath/actions/runs/49165234310) : même moteur SQLite 3.54.1, 0,813 s non chiffré contre 7,806 s chiffré pour 10 000 entrées. Dans le profil chiffré, execute/fetchone cumulent ~6,70 s de temps propre ; fin de transaction ~0,39 s. Cela ne sépare pas le coût d’AES des autres protections et des accès natifs.

- [Import SQLCipher par lots](https://github.com/mmxb88/QryptPath/actions/runs/49165463054/job/151243829885) : 93,137 s → 32,601 s sur 100 000 observations et 101 500 liens, un seul passage par variante. Base et WAL de tailles identiques, contrôle d’intégrité réussi ; pic RSS 43 944 → 44 328 Kio. Optimisation séparée, non activée par défaut ; aucune extrapolation au million ni à une charge de production.

## Hors périmètre / Not established

Pas de qualification utilisateur avec des professionnels consentants ni de bénéfice chronométré démontré. Pas de fusion dans main, de modification du système du PC de Maher, de distribution de nouveau Setup, de mise en production, de changement Product Hunt ou de réactivation du relais. Voir la politique clés/export pour les étapes non exécutées.
