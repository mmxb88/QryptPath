# QryptPath Dashboard R4 — local Windows pilot

Compile from this folder with the installed .NET Framework x64 csc.exe:
    csc /target:winexe /platform:x64 /optimize+ /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll "/out:QryptPath Dashboard.exe" Dashboard.cs

The resulting WinForms executable must stay in this directory within the checkout.
It requires the existing Windows CP312 inventory venv and the same Windows user as the R3
DPAPI-protected ledger. It launches no server, registers no service, and does not scan,
modify, or export certificates. It queries the exact scheduled task without changing it.
It refreshes the authentic SQLite read-only projection every 15 seconds, without
overlap. Unavailable reads label prior data stale. The shortcut is per-user and
can be deleted without touching the inventory or the scheduled task.

The history chart plots additions and non-reobservations, not deletions; incomplete
runs are shown separately in the table. The historical R3 schema does not retain a
per-generation algorithm distribution or a certificate serial number for these
four Windows stores. A missing measurement must not be read as zero.
The PQ flag identifies known classical public-key algorithms to review, not a
vulnerability, exploit, measured priority, or quantum-security rating. Root and
CA certificate usage, endpoint exposure, protected-data lifetime and migration
dependencies are not measured by this view.

Offline UI pilot, not an autonomous installer: collecting new systems, SSH/TLS/
OpenSSL/Schannel evidence, cloud MSP supervision, CBOM UI export and a signed
standalone distribution still require qualification. The Stripe commercial flow
has no dependency on the dashboard.
