# QryptPath Dashboard R6 / Installer R2 — Windows x64 controlled pilot

This is an unsigned local pilot, not a public release. The Debian and Windows 11
installer paths have not been qualified. Do not bypass Defender or SmartScreen.

## Pinned inputs and build

Runtime: PSF CPython 3.14.11 standard amd64 embeddable, file and digest pinned in
Stage.ps1. The three PyPI wheel pins are there too. Runtime imports, SQLite and
AES-GCM were exercised; the package's CPython executable reported a valid PSF
signature, which does not sign the installer or dashboard.

    .\Stage.ps1 -PythonZip <official-zip> -Wheelhouse <locked-wheel-dir> -Stage <new-stage>
    <new-stage>\runtime\python.exe -I -B .\sbom_r2.py <new-stage> <directory-containing-zip-and-wheelhouse>
    .\Build.ps1 -Stage <new-stage> -Output <new-output>

The build uses the pre-existing Windows .NET Framework C# compiler. An
installed Python is not needed. SHA256SUMS covers every installed payload
file other than itself and the setup ownership marker. The CycloneDX 1.6 SBOM
lists packaged third-party components and does not describe a customer's
cryptographic inventory. It is not a CBOM export. An exact reproducible source
and pinned inputs are available; the complete executable is not established
as bit-for-bit reproducible. The package requires .NET Framework.

## Windows Task Scheduler

Schedule.ps1 describes half-hourly, hourly and daily profiles. The optional
trigger is at the current user's logon, not at machine boot. The design uses
limited privileges, interactive logon for user-bound DPAPI, IgnoreNew,
and StartWhenAvailable. Run-Inventory.ps1 checks its installed laboratory scope
and selected manifest entries, then uses the *bundled* interpreter. R2 gates
registration to a separately scoped lab task and never replaces R4.

A real one-time trigger is distinct from observing the 30/60 minute or daily
cadences in service. Actual recovery across reboot/sleep, true Windows 11/VM
coverage, automatic repair/upgrade/rollback, Windows Settings registration and
authenticode publisher trust remain release gates. Installer retirement keeps
the encrypted state; it is not a general version rollback.

## Product Hunt

The current public launch remains scheduled for December 16. Show the measured
local pilot; don't advertise an unrestricted download, production signing,
exploitation detection, a PQ security guarantee, MSP enrollment, or live billing.
Use a controlled pilot only if the remaining distribution gates are open.
