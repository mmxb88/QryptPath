# QryptPath Dashboard R5 / Installer R1

Private Windows x64 pilot. The installer and dashboard are **not Authenticode
signed**. Do not bypass SmartScreen or Defender. The bundled PSF-signed CPython
3.12.10 runtime is intentionally restricted to a compatibility lab, not approved
for production. An updated supported Windows runtime, signed packages and a fresh
Windows VM exercise are release gates.

## Build offline

Use PowerShell 7, the native .NET Framework 4.x C# compiler, the canonical PSF
3.12.10 amd64 embed archive, and the three matching wheels in stage.ps1. Obtain
and validate these separately. From the same source revision:

    .\stage.ps1 -PythonZip <zip> -Wheelhouse <dir> -Stage <new-dir>
    .\build.ps1 -Stage <new-dir> -Output <new-build-dir>

No pip or Python installation is needed at runtime. Embedded ._pth permits
only the runtime, vendor wheels, and packaged app. A second staging reproduced
258 input files byte-for-byte; PE and ZIP builds have not been proven
bit-reproducible. The installation ZIP is embedded in Setup.exe and authenticated
against a pinned SHA-256 before extraction. Setup stages files then publishes by
rename, and refuses an existing app folder. Lab local install, collect, and
uninstall are distinct switch-based paths. Installer validation reads all 260
installed hashes, independently validates shortcut targets, and denies overlap
with an existing install. No data or secret is bundled.

## First use and removal

Interactive setup asks before locally installing to the current user profile.
It creates per-user Desktop and Start menu shortcuts and performs a first,
read-only inventory of the four admitted Windows stores. The app reads a new
DPAPI/AES-GCM ledger that is separate from R4. Setup's --uninstall path removes
its matching shortcuts and retires the app directory, preserving encrypted
data separately. Stable in-place update/rollback and Windows task registration
are **not qualified** and are not enabled by R1. Existing inventory scheduler
configuration is left unchanged.

The R5 UI has 14 bilingual sections, light/dark modes, search and aggregate
CSV/JSON/HTML report preparation. Collections not yet connected, CBOM/PDF,
a context-specific PQ migration plan, cross-organization MSP and commercial
entitlements are not asserted to work. Historical observations are not evidence
of a demonstrated vulnerability. No cloud endpoint, network enrollment, Stripe
Live, or system certificate write is part of setup.
