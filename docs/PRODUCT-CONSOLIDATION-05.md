# Consolidation 05 — Desktop Windows de revue / Windows Desktop review

FR : le lanceur interne `QryptPath-Desktop.cmd` lance le nouveau module
`qryptpath.main` avec son interpréteur isolé. L'ancien CLI de recherche reste
distinct. Créer ou choisir un espace du compte Windows, autoriser l'analyse
locale en lecture seule, puis consulter le bilan et le plan. L'enregistrement
dans SQLCipher et la publication d'un rapport HTML/PDF demandent chacun
confirmation. Verrouiller ferme la session avant de changer d'espace.

EN: the internal launcher starts the isolated Desktop runtime, not the
research CLI. Select or create a local Windows-account workspace, approve the
read-only scan, then inspect results and the plan. Saving encrypted history
and exporting a report each requires separate consent. Lock closes the session
before switching. Reports are plaintext files in an owner-only NTFS folder.

The review package uses a new folder under Windows Local AppData. It does not
discover, migrate or overwrite RC02, af3ca15 or another deployment. There is no
cloud/MSP identity, no cross-user authorization, no portable recovery, no
automatic activation, and no backup UI in this entry point. The organization
name is a label, not authentication. A damaged or interrupted initialization
is not automatically overwritten. DPAPI and NTFS do not isolate an administrator
or another process acting as the same user. The official Microsoft CRT remains
a host prerequisite; the lab runtime is not a distribution admission, installer,
publisher signature, SBOM license clearance or proof on customer hardware.

The review workflow assembles Windows CPython/Tk and hash-pinned application
dependencies into a new isolated directory. It qualifies code loaded from that
directory, not a development checkout. Its jobs do not publish binaries.
