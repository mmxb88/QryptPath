# Security and support boundaries / Sécurité et périmètre

## Available pilot and review candidate / Pilote et candidat

**C07 (internal only / interne uniquement).** Reproducibility was demonstrated in the laboratory for the payload and unsigned Setup. Forced interruptions preserved the test workspace; seven installation directories remained after uninstall. The Setup is not eligible for distribution. / La reproductibilité de la charge utile et du Setup non signé est démontrée en laboratoire. Les interruptions ont préservé l’espace de test, mais sept dossiers d’installation sont restés après désinstallation. Le Setup n’est pas admissible à la distribution. [Journaux / Logs](https://github.com/mmxb88/QryptPath/actions/runs/49216718353)

The published Windows evaluation pilot and the integrated review candidate are separate. Neither is certified for production. Use fictional or explicitly authorized local evidence and keep Windows protections enabled. The distribution guide states which functions are in the downloadable pilot.

Le pilote Windows distribué est distinct du candidat intégré de revue. Aucun des deux n’est certifié pour la production. Utilisez des données fictives ou des preuves locales explicitement autorisées. Ne contournez jamais les protections Windows.

## Collection and evidence / Collecte et preuves

- The guided local scan is consented and read-only. In the review candidate, the Windows implementation reads fixed public certificate stores and bounded local metadata; the packaged PowerShell helper does not bypass execution policy. It does not copy private keys, scan other machines, or change configuration.
- Le bilan distingue présence, chargement et usage réellement observé. Une source illisible reste inconnue. Ni un nom de composant ni un réglage FIPS ne prouvent un usage ou la conformité.
- No automatic infrastructure remediation. Historical metadata and exported reports are not credentials, authorization proofs or evidence of a completed transition without corroboration.

## Storage and continuity / Stockage et continuité

- Lab Windows index: SQLCipher, owner-only NTFS and a DPAPI-wrapped key, with existing organization/session admission. Consent is separate for collection, history and export. A tenant label alone is not an identity boundary.
- Les rapports HTML et PDF exportés sont **en clair** dans un dossier privé ; la protection NTFS n’est pas un chiffrement du fichier et ne protège pas contre tout processus du même compte ni contre un administrateur du poste. Ne placez pas ces fichiers dans un répertoire synchronisé ou partagé sans autorisation.
- La restauration qualifiée en laboratoire crée une autre base, sans remplacer la base active. Elle reste limitée à la même identité Windows. La récupération intermachine, la rotation en production et une autorité indépendante contre le retour à un état ancien ne sont pas qualifiées.

- [Review 04 / Revue 04](https://github.com/mmxb88/QryptPath/actions/runs/49202695550): rotation only stages a separate generation. The laboratory generation authority is not independent in production. / La rotation prépare une génération séparée ; l’autorité de génération du laboratoire n’est pas qualifiée comme indépendante en production.
- [Review 05 / Revue 05](https://github.com/mmxb88/QryptPath/actions/runs/49205362166): the bundled Desktop uses the current Windows account; the local organization label is not a professional sign-in. This is not an approved installer, and portable recovery remains locked. / Le Desktop de revue utilise le compte Windows courant. Le nom de l’espace local ne vaut pas authentification professionnelle. Aucun installateur n’est admis pour ce candidat et la récupération portable reste verrouillée.

## Reporting / Signalement

Do not submit secrets, logs with customer identifiers, or crash dumps to a public issue. If GitHub's private vulnerability reporting is available, use it for a minimal report with the exact version, affected boundary and observed impact. Otherwise request a private reporting channel before submitting evidence. No guarantee of production support or response time is implied.

N’incluez ni secret, ni donnée client, ni archive brute dans une issue publique. Indiquez la révision exacte et le comportement constaté ; demandez un canal privé avant tout transfert de preuves sensibles.
