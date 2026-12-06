# QryptPath MSP Pilot — Windows portable package

Founder: Maher Daoud-Brikci. QryptPath source: MIT.

The first distribution target is a portable Windows x64 ZIP rather than a
machine-wide installer. Extract the entire directory and open QryptPath.exe.
Do not move the EXE alone: its bundled Python/Tk runtime and collector are required.
No separate Python installation or administrator rights required by design.
Use the supplied fictional CSV in the bundled examples directory first.
A local certificate-store collection requires explicit authorization and existing
Windows/PowerShell permissions; policy refusals are not bypassed.

The package candidate is unsigned. Do not disable antivirus, SmartScreen or
organization policy to run it. Use source and hashes for review and consult
your organization's approved software distribution procedure. Not yet a
qualified Windows 10 or production deployment. The Windows runner is the
initial build/smoke profile, not a substitute for independent user testing.
The native experimental TPM/SQLCipher/PQ laboratory is not bundled.

The build records exact source commit, Python version and resolved build
dependencies. It includes the project license and available bundled runtime
license notices. License completeness, dependency security review and
Authenticode signing are separate release gates; no public executable release
is authorized by a build alone. The bundle is not asserted reproducible.
No updater, telemetry, automatic remediation or network scanner.

Build tool: pinned PyInstaller 6.22.3 (https://pypi.org/project/pyinstaller/6.22.3/).
Portable packaging acceptance: build, extract to an isolated directory, execute
synthetic Tk import and HTML export from the EXE, verify the bundled collector
exists, record a checksum and retain the package as a workflow artifact.

## Explicit command for authorized local automation

From the extracted directory, invoke `QryptPath.exe --collect-report CurrentUser Root report.json` (PowerShell: use Start-Process -Wait -PassThru to observe the exit code). This collects only the chosen existing certificate store, writes a new local aggregate report and exits. Exit code 2 indicates refusal or failure. No automatic upload, elevation, execution-policy bypass or overwrite. The JSON is an assessed certificate report, not a migration inventory. Protect the file as local plaintext.

## Encrypted Control Center candidate

This build adds the local MSP Control Center and optional SQLCipher 4 encrypted workspace using the separately hash-pinned Windows CPython 3.12 x64 wheel. It also includes the authorized single-endpoint TLS observation UI. The encrypted smoke test creates a synthetic workspace, saves a revision, checks the actual native engine, reopens it, verifies integrity, and refuses a wrong key. The key must be separately protected and backed up. Windows key-file ACLs are not verified by the application; use an operator-private protected directory on an encrypted volume. Source inventories and report exports remain plaintext. No production, multi-user isolation, TPM or Windows 10 qualification is asserted. The published wheel hash pins bytes, not publisher provenance or an independent security audit.

## DPAPI, backup and session controls candidate

The updated executable supports current-user Windows DPAPI envelopes, encrypted inventory backup and restore to new databases, and local session locking. A raw key may be wrapped without deleting the original, which remains a sensitive recovery file. DPAPI-only generated keys have no independent recovery copy. Source and export reports remain plaintext. This portable single-operator edition is distinct from the Linux authorization service and its audit journal. No TPM or Windows 10 specific qualification, digital signature or production certification is asserted.

## Per-user installer candidate

The Inno Setup installer installs the same Windows x64 payload to the current user's local application programs directory and adds Start Menu shortcuts and an uninstall entry. It does not request elevation, install a service, configure networking, scan certificates automatically or install client data. Keep databases, keys, inventories and reports in independently protected locations outside the installation directory. Uninstall tracks installed files only; it does not recursively delete arbitrary user data. The installer is unsigned and this pilot does not claim independent security review or Windows 10 qualification. The build checks the installed executable and preserves a synthetic protected database outside the installation directory through uninstall. No automatic updates or paid signing certificate are included.

## Modernized Windows candidate

Native admission run 47605084849 passed 61 tests using CPython 3.14.10, Tk 9.0, SQLCipher Community 4.21.0, OpenSSL 3.5.10 (SQLCipher) and OpenSSL 3.5.9 (CPython). The alternative rotki-pysqlcipher3 wheel is installed by exact hash in an isolated environment; no simultaneous installation with sqlcipher3. A synthetic database written under the historical engine was opened and updated on a copy by the new engine and reopened under the historical engine. This does not guarantee migration of all databases. The LTS portable candidate uses the separate notices-lts directory and system-provided Microsoft runtime (see WINDOWS-PREREQUISITES.txt). Earlier package evidence applies only to earlier binaries. New executable and inventory qualification are required. The CPython declared dependency notices are derived from v3.14.10 PCbuild/get_externals.bat; exact binary provenance and full license/security review remain outstanding. No production or TPM assurance.
