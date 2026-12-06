# QryptPath MSP Pilot 0.1 — local assessment workflow

Maher Daoud-Brikci · MIT. Pilot candidate, not a certified production security product.
The portable planning core is separate from the experimental TPM/PQ/SQLCipher profiles.
No external Python packages, network calls, scanning, credentials or automatic changes.

## Start on Windows, macOS or Linux

Download or clone the candidate source. From its root with Python 3.10+:

```sh
python -m qryptpath.msp_pilot examples/msp-pilot.csv --input-format csv --tenant demo-only --horizon 60 180 --output assessment.html
```

Open assessment.html in a browser. Use its Print dialog to save as PDF; native PDF export is not part of this pilot. For machine-readable output:

```sh
python -m qryptpath.msp_pilot examples/synthetic.json --input-format json --horizon 60 180 --format json --output assessment.json
```

Use --language en for an English HTML report. Outputs must not already exist.
On Windows use python or py -3 as appropriate. No server or account is required.
Start with fictional data; only assess authorized, minimized non-secret inventories after your own security and privacy review.

## Graphical desktop (optional Tkinter)

From the same directory:

```sh
python -m qryptpath.msp_desktop
```

Select a CSV or JSON inventory, enter a tenant ID for CSV, choose a hypothetical horizon, click Analyze (Analyser), and export HTML or JSON. The interface is French; HTML output is French or English. Changing input parameters clears the analysis. Existing files are never overwritten. No external connection, account or web server.

Tkinter must be available in your Python distribution. If unavailable or a graphical display cannot be opened, use the CLI above. The desktop is an experimental local interface, not a multi-user application or signed installer. Automated real-widget testing uses Linux virtual display; Windows and macOS session tests do not establish native GUI compatibility.

## CSV fields

Exact header set: id, role, algorithm, duration_months, confidentiality_months, criticality, depends_on, evidence.
UTF-8 (BOM accepted), comma-separated, not Excel .xlsx.
One row per asset/cryptographic role, distinct IDs. Roles: key-establishment, signature, symmetric, unknown.
Use recognized algorithm names or unknown. Blank confidentiality means unknown.
Criticality 1–5; durations and confidentiality 0–1200 months.
Use pipe-separated dependency IDs, or blank for none. Evidence is an opaque reference, not proof. IDs and references use only letters, digits, dots, hyphens and underscores (max 100 characters).
Inventory max 4 MB and 10,000 assets. Cycles, missing dependencies and malformed inputs refuse.
Example contains five fictional assets.

## Product boundaries and pilot acceptance

Review order is a classification/criticality heuristic, not an executable migration order.
Critical path is a dependency-only lower bound, not a staffed project schedule.
Horizon is an assumption, not a prediction of quantum capability. Reported PQC is not verified.
No discovery, credential storage, tenant server, production security boundary, compliance certification or automated remediation.
Reports are plaintext local files; the operator must protect and delete them appropriately. An I/O failure can leave an incomplete newly created report; delete only after verifying the path and rerun with a new output path.

Pilot acceptance: install/run from a clean environment, import a synthetic CSV or JSON inventory, generate bilingual offline HTML and JSON, reject invalid inputs and preserve existing files. Record reproducible test results and collect feedback from a consenting MSP evaluator before wider deployment.

## Windows certificate discovery (read-only)

On an authorized Windows computer, in PowerShell from the source directory:

```powershell
if (Test-Path -LiteralPath .\cert-inventory.json) { throw 'Choose a new output path' }
.\collectors\msp_windows_inventory.ps1 -Location CurrentUser -Store Root | Out-File -LiteralPath .\cert-inventory.json -Encoding utf8 -NoClobber
python -m qryptpath.msp_cert_inventory cert-inventory.json --output cert-report.html
```

Select only an explicitly authorized existing store: CurrentUser or LocalMachine, My/CA/Root. Do not elevate privileges just to collect; respect existing permissions and execution policy. The collector opens read-only and exports aggregate OID pairs and counts only, without subjects, thumbprints, certificate bytes, private keys or endpoint scanning. The Python report distinguishes public-key and certificate-signature fields and never infers TLS usage, chain validation or migration readiness. Aggregates cannot establish individual asset ownership, duration, confidentiality or criticality; enter these separately in the migration inventory. No automatic merging or network discovery. In the desktop, open Certificats Windows, select an authorized scope and confirm Collecter; the collector uses the installed Windows PowerShell and respects execution policy. On Linux/macOS import a previously collected aggregate JSON report instead. Exports are assessment reports, not raw collector inputs. Protect aggregate metadata and reports as local plaintext.

### Desktop collection

On Windows, launch `python -m qryptpath.msp_desktop`. Click **Collecter Windows**, select an existing authorized store and explicitly confirm. The application calls the bundled read-only PowerShell script using the Windows system executable, without elevation or changing execution policy. The collection process has a 20-second timeout; the window may be temporarily unresponsive during this short operation. Results stay in memory until explicit export. The button is disabled on other operating systems; **Importer certificats** accepts a previously collected aggregate JSON on any platform. A failed operation clears the previous result. If the local execution policy refuses the script, use an organization-approved procedure or import a report; do not bypass the policy. This source-based interface is not yet an installer.

## Authorized single-endpoint TLS discovery

Only connect to an endpoint you are authorized to assess, with permission covering the DNS name, resolved addresses and port. No range or bulk scanning. From source:

```sh
python -m qryptpath.msp_tls_discovery server.example --port 443 --authorized --output tls-observation.json
```

For an authorized private CA, pass `--ca-file path/to/ca.pem` after reviewing the trust anchor. The TLS handshake uses the runtime trust policy and hostname verification; no insecure fallback, credentials, HTTP request, application payload or protocol enumeration. Records observed protocol, cipher suite, leaf certificate SHA-256 and local timestamp. The Python SSL API used here does not establish negotiated key-exchange group or certificate signature algorithm; PQC status remains unknown, even for TLS 1.3. A successful handshake is not a compliance, revocation or complete server capability assessment. Refused certificates produce no report. Connection timeout applies to individual socket operations, not a global DNS deadline. Reports may contain sensitive endpoint names and fingerprints; protect them locally. The source desktop now offers **Observer TLS**, with explicit authorization, an optional operator-selected private CA, a single asynchronous observation and HTML/JSON exports. Changing the inventory while a connection is pending discards its result; it does not cancel the underlying connection. DNS resolution has no global deadline. This new module is not in the earlier downloadable executable; a new build is required.

## Local MSP workspace (candidate)

A single trusted operator can maintain distinct client inventories and compare revisions. Use fictional data initially, in a private directory on an encrypted volume with appropriate OS access controls. The SQLite file is plaintext, including inventory inputs; tenant IDs are logical scopes, not access-control boundaries. No multi-user server or encrypted database integration yet. Never place it in a public/shared folder. No automatic creation on open, overwrite, deletion or migration.

```sh
python -m qryptpath.msp_workspace_cli pilot.sqlite create
python -m qryptpath.msp_workspace_cli pilot.sqlite save demo-only examples/synthetic.json --input-format json --horizon 60 180 --expected-revision 0
python -m qryptpath.msp_workspace_cli pilot.sqlite clients
python -m qryptpath.msp_workspace_cli pilot.sqlite history demo-only
python -m qryptpath.msp_workspace_cli pilot.sqlite read demo-only 1
```

Save a revised inventory with expected revision 1, then run `python -m qryptpath.msp_workspace_cli pilot.sqlite compare demo-only 1 2`. Both snapshots must share the same hypothetical horizon. Differences show added, removed and reclassified/reported algorithm changes, not verified remediation. Input hashes detect accidental changes to the stored raw input, not malicious rewriting or rollback. The workspace is limited to 1,000 snapshots per client; storage usage depends on input size. The source desktop now opens **Centre de contrôle MSP**: create or open an existing workspace, enter the client ID and expected revision, import a CSV/JSON inventory after explicit confirmation, select a client to view revision history, compare two revisions with the same horizon, or export the selected revision as French HTML. No bundled executable support yet. The UI stores plaintext and does not establish a security boundary between clients. Certificate and TLS observations are not automatically merged into planning snapshots.

## Optional encrypted workspace (Linux qualification candidate)

This source-only profile uses SQLCipher 4 and a separately stored random 32-byte binary key. It refuses operation without its dependency, on an incorrect key, or on a plaintext database. There is no implicit conversion or fallback. Use the pinned Linux laboratory wheel in requirements-sqlcipher-lab.txt in a separate virtual environment.

```sh
python -m qryptpath.msp_workspace_cli pilot-encrypted.db --key-file /private/keys/pilot.key generate-key
python -m qryptpath.msp_workspace_cli pilot-encrypted.db --key-file /private/keys/pilot.key create
python -m qryptpath.msp_workspace_cli pilot-encrypted.db --key-file /private/keys/pilot.key save demo-only examples/synthetic.json --input-format json --horizon 60 180 --expected-revision 0
python -m qryptpath.msp_workspace_cli pilot-encrypted.db --key-file /private/keys/pilot.key integrity
```

Protect and back up the key separately; loss means loss of access. The key is loaded into process memory; no hardware-backed storage or reliable memory erasure is asserted. This profile does not protect against a compromised operator, full rollback, or unauthorized access to plaintext source files or exports. No automatic migration, recovery or rekey yet. Windows/macOS native dependencies and packaging are not qualified for this encrypted profile. Use synthetic data until independent assessment.

### Graphical encrypted workspace

In the source desktop Control Center, select **Nouvelle clé** to generate a separate key file, then **Créer chiffré** to initialize a new database or **Ouvrir chiffré** to reopen one. Select the existing key file explicitly. The **Intégrité** button checks SQLCipher and SQLite integrity. A failed encrypted open clears the active workspace; it never falls back to plaintext. Existing plaintext databases are not converted. The key is held in process memory while the encrypted workspace is open; closing the window is not guaranteed memory erasure. Exports and source files are still plaintext. The Linux SQLCipher GUI requires qualification; the Windows portable package does not yet include this profile. Use only synthetic test data until independently assessed.

## Encrypted backup and restore (candidate)

With the SQLCipher profile, create a separate destination key and copy the encrypted workspace to a new database. Never overwrite the source or a previous backup. Use a private directory and keep keys separately protected.

```sh
python -m qryptpath.msp_workspace_cli pilot.db --key-file pilot.key backup backup.db --destination-key-file backup.key
python -m qryptpath.msp_workspace_cli backup.db --key-file backup.key restore recovered.db --destination-key-file recovered.key
```

The destination keys must already exist. The copy validates source integrity, contiguous revision histories, original input digests and inventory semantics, then verifies an ordered logical digest after reopening the destination. Source and destination use separate database files; no plaintext intermediate file is created. A failed copy after creation may leave an unqualified encrypted destination; do not treat that as a valid backup. Limits: 10,000 total snapshots or 256 MiB original input per copy. No authenticity/freshness guarantee against a privileged writer or full rollback; no replacement of an existing production workspace, automatic scheduling, key recovery or crash/power-loss qualification. The source Control Center now also includes **Sauvegarder vers une nouvelle base** and **Restaurer vers une nouvelle base**. Open the encrypted source or backup first, select a new destination and an existing destination key, then explicitly confirm. The source remains open and unchanged; open the restored file separately to use it. The UI does not automatically switch to the restored database. The operation is synchronous and can temporarily block the window. This new backup UI is not included in the earlier downloadable Windows executable.

## Local session controls (candidate)

The Control Center has a **Verrouiller** action and a five-minute inactivity timeout measured using a monotonic clock while the Tk event loop is responsive. Locking drops the active workspace reference and clears the displayed client, history and comparison. Reopen the workspace explicitly and select its key again for encrypted workspaces. Open an existing workspace with **Consultation à l’ouverture** checked to refuse imports, backup/restore and report exports through this controller. It is an application workflow restriction, not a database read-only connection, authentication, role-based access control or a hostile-user security boundary. An operator who possesses the key and OS file access can reopen in editing mode or use other software. Idle locking does not interrupt synchronous operations, guarantee key memory erasure, remove OS dialog history or revoke previously exported plaintext. A session-generation check refuses pending write/export confirmations after lock or workspace replacement. Protect the account, key files and OS session separately.

## Identity and authorization broker (source candidate)

The new `msp_access.AccessRegistry` creates a separate SQLCipher database with an explicit bootstrap administrator, per-user salted PBKDF2-HMAC-SHA256 password verifiers (600,000 iterations), and scoped analyst/viewer accounts. `AccessBroker` holds both encrypted database handles and offers login, logout, account creation/revocation, client listing, inventory read/history/compare and authorized save. Sessions are randomly generated, held in memory and expire after 15 minutes; revocation is checked on each operation. Analysts may write only their assigned client; viewers may read only their assigned client; the bootstrap administrator may access all clients. This is a trusted in-process broker for an integration boundary to be developed, not an authenticated desktop or network service. The existing single-operator desktop and CLI do not use the broker. Do not give restricted users access to either key or database file or the broker process. A trusted operator initializes an explicit one-time random workspace binding shared by the encrypted workspace and identity registry (registry schema 102). Mismatched bindings are refused, including after opening a session. The broker limits authentication attempts to 5 per username and 40 globally in a rolling 60-second window; counters are in-memory and per broker, not persistent or distributed. OS process isolation, account reset, registry backups/rollback protection and audit trails are not yet implemented. The prior schema 101 is refused, not automatically migrated. A failed initialization may leave an empty registry file or a bound workspace without a completed registry; there is no cross-database atomicity or automatic recovery. Existing logical workspace backups do not copy the identity binding or registry; they are inventory backups only, not full authorization-service disaster recovery. Do not deploy as a production identity service. Only synthetic data should be used for qualification. No public endpoint is introduced.

## Local authorization service (POSIX candidate)

The new `msp_local_service` exposes only an allowlisted, length-prefixed JSON RPC protocol over a Unix-domain socket. The service process loads both encrypted databases and keys, and clients need only the socket and their login credentials. No TCP listener, web API, arbitrary SQL or filesystem access is exposed. Provision the service with an unprivileged dedicated OS identity, private data/key directories inaccessible to clients, and a service-owned socket directory not writable by clients. A separate trusted client group may connect through mode 0660; the socket group must be provisioned by the operator. Never run as root. The daemon is serial with bounded frame size and per-socket operation timeout; the timeout is not an absolute request deadline, so a slow client may block other clients. No OS service installation, peer identity validation, cross-UID qualification, Windows named pipe, audit or coordinated backup yet. Existing desktop/CLI remain single-operator and bypass this broker; do not provide them or database keys to restricted users. This candidate requires synthetic-data qualification before deployment.

### Separate-UID qualification candidate

The disposable Linux runner now has a dedicated cross-UID admission harness: three unprivileged accounts, a service-owned mode-0700 private data directory and a mode-0750 socket directory shared only with a client group. The service process owns the keys and listens on a mode-0660 Unix socket. The client tests direct reads of both databases and both keys, private directory listing, socket deletion and replacement, scoped read/write and administrator-only operation refusal. A third account outside the group must fail to connect. Root is used only to provision and orchestrate the disposable runner; the service and clients are unprivileged. This test does not establish root resistance, protection from malicious service-owner code, production deployment hardening, Windows isolation or a complete audit. No new user accounts are created on the user's computer.

## Encrypted service journal (candidate)

The production-facing service command now requires an explicitly provisioned separate SQLCipher audit database and key: use `python -m qryptpath.msp_service_audit create --audit audit.db --audit-key audit.key` with an existing 32-byte key, then add `--audit audit.db --audit-key audit.key` to the local service command. The trusted offline operator may run the same audit command with `verify` instead of `create`. The journal contains operation, UTC timestamp, random correlation ID, intent and outcome only; it deliberately excludes passwords, session tokens, input payloads, user identity and tenant names. A keyed chain and stored head detect edits/truncation relative to the current database. Journal admission refuses unresolved intents and invalid chains. A journal failure blocks further service operations. Intent is recorded before dispatch; outcome is recorded after dispatch but before reply. A failed outcome write can leave a committed operation with no successful reply; the unresolved intent is not evidence of rollback, and requires operator reconciliation. No automatic retry or reconciliation is provided. A full rollback of the audit database and head remains possible, and no external witness, independent key authority or identity-attributed audit is established. Capacity 100,000 events (two per RPC); no rotation or coordinated audit backup yet. Low-level test harnesses may instantiate LocalService without a journal; the command-line daemon requires it. The prior cross-UID test did not cover the new journal.

## Windows DPAPI key envelope (candidate)

The native Windows current-user DPAPI adapter wraps 32-byte keys using CryptProtectData and unwraps with CryptUnprotectData. No machine-wide flag or UI prompt is enabled. Use `python -m qryptpath.msp_windows_dpapi generate workspace.dpapi` to create a new protected random key or `python -m qryptpath.msp_windows_dpapi wrap workspace.dpapi --source-key workspace.key` to wrap an existing key. `verify` confirms that the current Windows account can decrypt a valid 32-byte key. No existing file is overwritten or deleted. Existing raw keys remain plaintext and must be protected separately. The source API `load_protected_key` supplies the decrypted key to SQLCipher; the desktop and Windows executable have not yet integrated the envelope. DPAPI is OS-backed, not evidence of TPM-backed non-exportability, hardware attestation, cross-account isolation, or recovery on another machine. The native API uses temporary buffers, but Python copies of keys may persist in memory. A compromised authorized Windows account may decrypt its keys. Keep separately protected recovery material and do not use real client data until independent review. The Windows acceptance job runs actual DPAPI and SQLCipher without invoking a hardware TPM.

### DPAPI desktop integration (candidate)

Windows users may select **Nouvelle clé DPAPI** or **Protéger une clé existante** in the Control Center. The latter preserves the raw recovery key; store that original independently in a protected location. Select a .dpapi envelope when opening or creating an encrypted workspace or specifying a backup destination key. The loader chooses DPAPI by the explicit .dpapi suffix and never falls back to a raw key after failure. A new DPAPI-only key has no independent recovery copy; recovery on another Windows account or machine is not guaranteed. SQLCipher still receives key material in process memory. The updated portable build requires actual DPAPI, backup/restore and session-lock smoke results before retaining an artifact. This is a single-operator desktop, not the cross-UID authorization service. No TPM claim.
