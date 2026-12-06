# QryptPath MSP — Windows x64 experimental deployment

**Synthetic laboratory only.** This is not a production installation guide. Use an isolated disposable Windows VM, not a workstation containing customer data. The package is unsigned. No network endpoint, service account provisioning, automatic service rights changes, or production approval is provided.

## Package layout

- client/: portable QryptPath-MSP-Client.exe and its complete runtime.
- server/: portable QryptPath-MSP-Server.exe and its complete runtime.
- admin/: portable QryptPath-MSP-Admin.exe and its complete runtime; administrator-only offline recovery.
- QryptPath-LabService.psm1: explicit manual service registration and removal.
- QryptPath-LabSetup.psm1: first-run preparation with protected storage ACL readback.
- QryptPath-LabSetupGUI.psm1: native setup assistant.
- QryptPath-LabServiceGUI.psm1: explicit service registration, start, stop and removal controls.
- MANIFEST.json: SHA-256 and length of each distributed payload file.
- LICENSE and runtime-notices in each executable directory: project and third-party terms.

Do not separate executables from their _internal directories. Verify the outer archive SHA-256 against independent build evidence, then verify the manifest before staging. The manifest alone is not a signature or a trust root.

## V5 graphical preparation (see manifest for exact qualification)

Use a trusted elevated 64-bit PowerShell session in STA mode on a disposable Windows VM. First verify the archive externally and stage it in a new protected directory. Do not run scripts from an unverified archive. The separately distributed verifier can authenticate and stage the archive but does not establish ACLs or install anything.

Pre-provision both standard local accounts and the service logon right, and independently verify the protected root and all executable/module ACLs. Import QryptPath-LabSetupGUI.psm1 and call New-QryptPathLabSetupWindow; display its Form with ShowDialog(). The operator must explicitly confirm the isolated synthetic setup. Enter separate application credentials (not Windows passwords) and the two account SIDs. Record the nonsecret service name and pipe; the assistant does not create Windows accounts, grant rights, register or start services. The returned State.Result contains the setup plan on success. Dispose the window after closing it. Do not repeat a failed preparation into a partial destination.

With the successful setup result, import QryptPath-LabServiceGUI.psm1 and call Show-QryptPathLabServiceWindow -Plan with that result. Enter the dedicated Windows service account password only for registration. Confirm each action individually. Start and stop are separate; removal is refused while running. If the state is uncertain, inspect manually rather than retrying. The graphical control does not persist credentials or delete storage, accounts or rights. Use the manual procedure below as an alternative, not in addition to a completed graphical preparation.

## Required setup (manual alternative)

An administrator must pre-provision a new local directory matching C:\qp followed by exactly ten lowercase hexadecimal digits, two distinct non-administrative local accounts (service and client), and the service account's Log on as a service right. Do not modify a shared policy or grant administrator privileges. Use a separate disposable machine. Apply protected ACLs: administrator and SYSTEM full control; service and client read/execute on program files; only administrator, SYSTEM and service account on private storage (service needs modify access); no client write access to the executables or service configuration. Check the actual ACLs and effective privileges independently. The registration module does not provision or prove these ACLs.

Copy the full server directory into the staged root's server directory, the client into client, and the registration module into the root. Create private/ only after configuring its access restrictions. Add private/SYNTHETIC-ONLY containing exactly the ASCII text QryptPath disposable lab v2, with no trailing newline. For first initialization only, create private/bootstrap.json containing exactly admin_password and analyst_password, distinct randomly generated printable ASCII strings of 24–128 characters. Use a secure local editor or provisioning process; do not put the values in command-line arguments, logs, chat, or source control. Retain the required credentials separately in an approved secret store. The server consumes the bootstrap file after creating its stores. File deletion is not secure erasure.

Create a fresh QryptPath-Lab-<16 lowercase hex> service name and QryptPath-MSP-<32 lowercase hex> pipe name. Use the actual local account SIDs, not guessed SIDs. Import the registration module from a trusted administrator-controlled path and create a plan using Get-QryptPathLabPlan -Root ... -Name ... -Pipe ... -OwnerSid ... -ClientSid ... . Register only with Register-QryptPathLab -Plan ... -Credential ... -AuthorizeSynthetic, passing a PSCredential for the dedicated service account. Start manually with Start-Service after confirming the registered configuration. Verify the service reaches Running and bootstrap.json no longer exists. On a failed initialization, retain the evidence; do not delete partial databases, reset keys, or retry automatically.

Run the complete client package under the designated standard client account, with --synthetic-only --pipe <pipe name> --owner-sid <service SID>. Enter the analyst credentials in the GUI. It should show only the synthetic alpha inventory. Logout before closing. The client has no SQLCipher engine or direct key access. V4 adds explicitly confirmed inventory writes through the authorized service.

## New client functionality (V4; see exact package manifest)

The V6 client/server pair passed the hosted native multi-tenant qualification in run 47617742552, with 79 preflight tests, 52 operations, 104 audit events, twelve expected denials and zero unresolved intents. The unchanged deployment modules were qualified separately with V4 in run 47616119581. The dashboard presents the inventory supplied by the server, not a verified discovery or compliance result. Revision tracking compares two retained inventories for the selected tenant only, using the same scenario horizon. Removed assets and changed algorithms are not proof of remediation. The inventory index is captured at login; reconnect to refresh it. The V4 native pipe admits frames up to 1 MiB. A separate capacity qualification (47614949741) exercised 100, 500 and 1000 synthetic assets. This is not a universal asset-count guarantee; encoded size, dependencies and history length matter.

The Export HTML action requests a fresh authorized inventory read, requires explicit consent, and exclusively creates a new local HTML file. It never overwrites a file. The exported report is plaintext, not a SQLCipher backup. Choose an authorized private local directory; do not share outside the lab. French is the graphical default; the report renderer also supports English through its API. The file includes the inventory revision, source SHA-256 and scenario limitations. File access and retention after export are the operator's responsibility.

The Import inventory tab accepts CSV or JSON. Select an existing authorized tenant, provide the scenario horizon, validate locally and review the source SHA-256 and proposed revision. Confirm synthetic data before saving. The server checks authorization and expected revision. No automatic retry follows an uncertain write: reconnect and inspect the history before any further attempt. Source files are not modified. This interface is not a discovery scanner or production remediation tool.

## V7 local certificate discovery

The frozen V7 client passed native Windows observation of 554 root certificates twice in run 47618807715, without uploading real fingerprints. A separate synthetic observation was used to create revision 5 and verify persistence after restart. The collector reads public certificate metadata only and never accesses private keys. Observations remain in memory; each store requires explicit consent. A fingerprint identifies a certificate, not an application or a proven cryptographic usage. To append a manually reviewed asset, supply the exact original source inventory matching the current revision hash and manually declare usage, duration, criticality and dependencies. Review and separately confirm the resulting complete revision before saving. No automatic remediation or trust-chain verification is performed.

## V6 application administration (retained in V7)

The Administration tab allows a logged-in application administrator to retrieve account metadata, create a scoped reader or analyst, revoke an account and create a new tenant through its first validated CSV/JSON inventory. Server-side authorization is required for each operation. A reader cannot write inventory or list users; an analyst cannot create tenants. Revocation is irreversible in this candidate and invalidates existing sessions. Reload the directory after confirmed changes; reconnect and inspect the state after an uncertain mutation. Windows accounts and application accounts remain separate. The account list does not include password verifiers or tokens. A shared permitted Windows client SID does not prove isolation between mutually untrusted people using that same OS identity.

## Offline recovery administration

V6 requires the updated recovery administrator because older packages do not recognize the new list_users audit operation. Run 47618073814 verified the frozen recovery GUI with 14 events including account-list access, a new tenant and a revoked reader. Never downgrade an existing registry/audit store to an older tool that cannot validate its events.

The admin executable must be staged in a separate administrator-controlled directory, inaccessible to the designated standard client account. Launch QryptPath-MSP-Admin.exe --synthetic-only as the trusted operator. Stop the exact service and exclude all other database writers first; the GUI does not check SCM or stop it automatically. Select Backup or Restore, the source directory, a new nonexistent destination under a private parent directory, the directory holding the three database keys, and a separate 32-byte recovery key file. Apply and verify private Windows ACLs on the source, destination parent and keys before running. The two explicit checkboxes are required for each operation.

The backup contains three encrypted database files and an authenticated manifest, not keys. Keep the database keys and independent recovery key in approved separate storage. Restoration creates a new directory and never overwrites the original. A failed operation may leave partial output; isolate and inspect it instead of retrying automatically. Successful offline recovery does not automatically install, switch or restart the service. A separate hosted laboratory qualification proved a manual service cutover to recovered files (run 47613887299); this is not an automatic cutover feature and does not qualify every package or host. It cannot detect an old but authentic backup without an independent freshness witness.

## Removal and limitations

Stop the service, verify Stopped, and run Unregister-QryptPathLab -Plan ... -AuthorizeSynthetic. The module refuses to remove a running or mismatched service. It does not delete any data, key, account or service logon right. The administrator is responsible for separate account and right cleanup in the disposable VM. Do not reuse the test harness on a real PC.

Remaining gates include protected storage admission at runtime, crash-safe automated cutover and rollback, independent audit freshness, broader input and failure tests, multiple OS client identities, larger or concurrent workloads, and signing. No claims of production security, physical TPM protection, audit certification or customer-data readiness. The supplied synthetic credentials are not a substitute for production provisioning.

Project author: Maher Daoud-Brikci. Project source: https://github.com/mmxb88/QryptPath .
