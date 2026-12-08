# QryptPath — standalone offline planner

Candidate source profile. This is not the previously published Windows pilot or the encrypted MSP service. No production security certification or new executable release is asserted.

## Start

In a fresh clone, inspect the candidate branch `product/offline-planner-r1` and use Python 3.10+ with Tk installed:

```sh
python -B -m qryptpath.offline_planner
```

Windows: use an authorized Python installation with Tcl/Tk. Linux: Tk must be installed through your distribution. Basic inventory analysis uses the standard library. Encrypted `.qpp` projects require the `cryptography` package; the qualified Windows build uses the exact locked wheels in `packaging/windows/offline-planner-build-locked.txt`. Platform qualification must be checked separately; a source command is not proof of installation on every workstation.

## Working with an authorized inventory

1. Create the fictional CSV template from the window, or select your own authorized CSV/JSON inventory (CSV accepts comma or semicolon separators with the required header). Alternatively, create or edit an inventory in the native editor. Do not store keys, credentials, certificate private material or secrets in the inventory.
2. For CSV, enter a short pseudonymous tenant identifier, e.g. `team-a`. JSON already contains the tenant.
3. Enter hypothetical quantum-capability horizons in months, between 1 and 1200, lower then upper. These are assumptions, not forecasts.
4. Confirm that you are authorized to process this inventory in your current environment. Analyze.
5. Review the classification, priority, dependencies, earliest finish and scenario margin for each asset. A missing or unrecognized algorithm is not treated as safe. A declared PQC algorithm does not prove secure implementation.
6. Export to a new HTML or JSON file only if explicitly authorized. HTML is available in French and English. The output is plaintext; use a private approved directory on a filesystem supporting hardlinks. Existing files are not overwritten.
7. Changing the selected input or any analysis setting clears the old result. Use **Verrouiller** before leaving the workstation. After five minutes of inactivity the application also revokes the current session and discards unsaved changes. This clears application state, not OS memory securely; existing files are not deleted.
8. Use **Comparer** to vary one asset’s migration duration without modifying the original inventory; use **Chronologie** for dependency-based dates and schedule float. These are conditional lower bounds, not a resource-constrained deployment schedule. Filters affect the view, not the full report export.
9. Save the analyzed inventory as a new `.qpp` encrypted project with a strong unique passphrase (minimum 16 characters). Reopen it with the passphrase; the software authenticates the file before recalculating. The passphrase cannot be recovered. Save a new file for each revision; existing files are not overwritten.

## Acquiring a local Windows inventory

Open **Éditer un inventaire… → Découvrir Windows…**. Select CurrentUser (your profile) or LocalMachine (machine-wide), then My (personal), CA (intermediate), or Root (trust anchors). Confirm your authorization and select Collecter. The collector reads only the selected existing store; it does not elevate privileges, bypass PowerShell policy, export certificates, read private keys, or scan remote computers.

The result is an observation queue of certificate SHA-256 fingerprints and two reported algorithm OIDs, not a verified list of deployed applications. The same certificate can occur in multiple stores. A root certificate is not necessarily in active use. Coverage and trust remain unverified. Key size, expiry, application identity and dependencies are not collected by this adapter.

Select an observation, choose the role that you have independently confirmed (unknown if uncertain), and prefill a draft. Explicitly enter a migration duration and criticality, review dependencies and confidentiality lifetime, then validate the asset. Do not assume a certificate is a distinct application asset. Repeat for the relevant assets; the editor refuses an existing generated identifier rather than replacing it. Save the inventory as a new JSON file, authorize processing and analyze. The observation JSON export is separate, plaintext and is not directly a migration inventory. Use only an approved private directory.

Acquisition is newly integrated on the candidate branch, with real local Windows collector qualification and synthetic graphical handoff tests in CI. No network-wide, Active Directory, SSH or automatic application discovery coverage is asserted. The standalone profile still does not acquire inventories automatically without an explicit operator action.

## Acquiring a TLS endpoint observation

Open **Éditer un inventaire… → Observer TLS…**, enter a single authorized DNS name or IP address and port, then confirm consent. A connection uses the system default trust profile, TLS 1.2 or later, and mandatory certificate and hostname validation. Private CA support is available in the Python adapter, not yet exposed in the desktop interface. No HTTP request, client credentials, insecure fallback or automatic network sweep is performed. DNS resolution may involve the system resolver; use an approved network. An already-started handshake is not actively cancelled when the window locks, but the result is discarded and cannot repopulate the editor.

The observation displays the negotiated protocol, cipher suite and certificate fingerprint. Key exchange group and handshake signature are reported only when the runtime exposes them. A single successful connection cannot demonstrate all server capabilities, certificate revocation status or post-quantum assurance. The draft retains a pseudonymous endpoint ID and a hash of the observation; a hybrid group remains review-required in the current planning engine. The operator must supply migration duration, criticality, confidentiality horizon when relevant, and dependencies.

The single-endpoint TLS acquisition passed the real loopback and native graphical qualification on Windows ([run 48126647483](https://github.com/mmxb88/QryptPath/actions/runs/48126647483)). TLS 1.3 negotiated, no application payload was received, and an untrusted certificate and wrong hostname were rejected. This runtime did not expose the negotiated group.

## Acquiring observations from an explicit TLS endpoint list

In the editor, select **Liste TLS…** and import a UTF-8 CSV with exactly the columns `host,port` (comma or semicolon). The list is limited to 32 distinct, explicitly named endpoints; IP ranges, wildcard names and URLs are refused. Review every address and port before confirming authorization. Collection is sequential, with no range expansion or retries. Failures remain visible and do not imply absence of encryption. Use Arrêter to prevent subsequent connections; an already-started connection may complete but its result is discarded.

Select an observed row, supply migration duration and criticality explicitly, and review optional confidentiality lifetime and dependencies before validating the planning asset. Multiple reviewed rows can be added to the editor without repeating connections. The observation JSON export remains separate from the planning inventory and contains sensitive endpoint metadata in plaintext. The editor remains unsaved until the operator explicitly saves it. Batch acquisition passed [native qualification 48127137385](https://github.com/mmxb88/QryptPath/actions/runs/48127137385) with synthetic endpoint observations. Single-endpoint real loopback TLS was verified separately.

## Public certificate acquisition on Linux

Use the candidate source and an authorized Python environment with cryptography installed. For example, on Debian/Ubuntu, collect metadata from the public CA bundle:

```sh
python -B -m qryptpath.offline_public_certificates /etc/ssl/certs/ca-certificates.crt --authorized --output public-certs.json
```

Select **Certificats / Linux…** in the editor to import the metadata snapshot or a public PEM/CRT/CER/DER certificate file directly. The collector refuses mixed private-key PEM files and does not follow file symlinks or recursively scan directories. Metadata comprises certificate fingerprints and algorithm OIDs, not private keys, application identities or proof of certificate trust. In [Linux qualification 48128906104](https://github.com/mmxb88/QryptPath/actions/runs/48128906104), 120 distinct public CA certificates were observed. A legacy serial-number deprecation warning was reported. [Windows qualification 48128862825](https://github.com/mmxb88/QryptPath/actions/runs/48128862825) verified import and graphical review.

## Installed cryptographic component inventory

From an authorized Python environment, run:

```sh
python -B -m qryptpath.offline_crypto_components --python --authorized --output python-components.json
```

On Debian/Ubuntu, read the explicitly selected dpkg status database:

```sh
python -B -m qryptpath.offline_crypto_components --dpkg-status /var/lib/dpkg/status --authorized --output linux-components.json
```

The selected dpkg file must be an ordinary file of at most 6 MB. Package selection is an explicit finite allowlist/pattern set, including OpenSSL, GnuTLS, libgcrypt, libsodium, OpenSSH and selected Python cryptographic distributions. The collector reads installed package metadata only; it does not start applications or load the detected libraries. In the graphical editor, **Composants…** accepts the JSON snapshot or a selected dpkg status file. In a frozen executable the Python environment refers to its own bundled runtime, not every Python installation on the machine. These observations remain separate from migration assets. Presence and version alone do not establish usage, loaded versions, vulnerable configurations, CVEs or PQC capabilities. The component collector passed [Linux qualification 48134170726](https://github.com/mmxb88/QryptPath/actions/runs/48134170726) with 11 installed packages matching independent dpkg-query metadata and [Windows qualification 48134128863](https://github.com/mmxb88/QryptPath/actions/runs/48134128863) with 30 tests.

## Application shared-library mapping (Linux)

Choose a running process that you are authorized to inspect and that belongs to your own user account. Supply its exact PID and a pseudonymous application alias. Do not elevate privileges to bypass access restrictions.

```sh
python -B -m qryptpath.offline_process_mappings --pid PID --alias app-a --authorized --output app-mappings.json
```

Replace PID with the selected process ID. Import the metadata file using **Cartographie applicative…** in the editor. The collector reads only bounded procfs metadata (status, stat and maps), not process memory, environment, command line or private keys. It refuses unstable mappings, changed process identity or mismatched user IDs. Only allowlisted shared-library basenames and the deleted-file indicator are exported, together with the operator's alias. Paths and memory addresses are omitted. A filename does not establish a loaded library's exact version, provenance, cryptographic operations or security. Statically linked and non-allowlisted libraries are outside coverage. A mapping to a deleted file requires review. Imported observations are unverified and do not create planning assets automatically.

The Linux mapping collector passed [run 48136242883](https://github.com/mmxb88/QryptPath/actions/runs/48136242883): libssl and libcrypto were actually mapped in an owned laboratory process. The graphical import passed [run 48136265610](https://github.com/mmxb88/QryptPath/actions/runs/48136265610), 32 tests.

### Windows process mapping

The same CLI command selects the Windows backend automatically on Windows. The **Cartographie applicative…** window also accepts an explicit PID and operator-defined alias, with consent reset whenever either changes. Windows uses Tool Help module snapshots and compares process user SIDs using read-only token queries. It requests limited process query and synchronization rights, not VM read access or debug privileges. Two snapshots must agree and the original process must still be running. No arbitrary memory, module contents, full paths, token values or PID are exported. Recognized DLL basenames include CNG/CryptoAPI, Schannel and selected OpenSSL-family libraries. Windows cannot establish the deleted-file state using this adapter, so it is represented as null. Protected, inaccessible, cross-user or unstable processes are refused. The backend passed [Windows qualification 48139091415](https://github.com/mmxb88/QryptPath/actions/runs/48139091415): seven recognized mapped library names in a laboratory process and 33 tests; it is not proof that a mapped module performs a cryptographic operation.

## Unified multi-machine observation register

Apply the intended tenant alias in the inventory editor and open **Registre des observations…**. For each collector snapshot, enter the operator-defined machine alias, confirm authorization and import its JSON. Supported inputs include Windows certificate metadata and review reports, public certificate snapshots, Python/Debian component snapshots, Windows/Linux process mappings, single TLS observations and completed TLS batches.

The register preserves exact source bytes and SHA-256 digests, rejects duplicate source bytes within the same machine alias, consolidates identical normalized observations within that alias and preserves different observations or versions. Machine aliases and provenance are operator-declared, not authenticated. Different stores or machines are not silently merged; a repeated certificate is not necessarily a separate application asset. TLS import never repeats the network connection. Refused observations are retained separately.

The register is limited to 64 source files, 2 MB per source, 3.5 MB total original source data and 10,000 distinct normalized rows. The current desktop candidate saves to a new password-protected `.qpr` file and restores only under the same tenant alias. An independent random 16-byte salt, scrypt (N=131072, r=8, p=1), and AES-256-GCM protect the serialized register; the format header and tenant alias are authenticated as associated data. A fresh nonce is generated for each encryption. The phrase must contain at least 16 characters; no password recovery is supplied. Legacy plaintext JSON registers can be imported only after explicit confirmation and saved to a new encrypted file. Existing plaintext source files and old register copies are not encrypted or deleted by this operation. Hashes detect inconsistent bytes, but are not signatures or protection against an attacker who can rewrite the file and its digests. This scope check is not multi-user access control. Use an approved private directory; locking discards in-memory unsaved observations without secure-erasure guarantees. No planning assets are automatically created. The encrypted format passed [Windows qualification 48140679240](https://github.com/mmxb88/QryptPath/actions/runs/48140679240) with 37 tests, including authentication, tamper rejection, wrong-tenant rejection and revocation during password dialogs; it does not establish multi-user authorization, source authenticity, secure memory erasure or anti-rollback protection. The initial plaintext register passed [Windows qualification 48140109488](https://github.com/mmxb88/QryptPath/actions/runs/48140109488) with 35 tests.

## SSH public key inventory

Choose a public `.pub` file with bare OpenSSH public-key records (one key per line, optional comments). In the editor select **Clés SSH…**, authorize the import, and choose the file. Alternatively, collect a metadata snapshot using the candidate source:

```sh
python -B -m qryptpath.offline_ssh_keys /etc/ssh/ssh_host_ed25519_key.pub --authorized --output ssh-public.json
```

Only select an existing public key file on a machine you are authorized to inspect. No private key files, certificate records, known_hosts format or authorized_keys options are supported. The adapter recognizes RSA, ECDSA and Ed25519, and declares legacy DSA metadata support subject to runtime parser availability. It parses canonical public key encodings, deduplicates fingerprints and retains algorithm, size and SHA-256 fingerprint (hexadecimal), not key bodies or comments. No SSH connection is made. Export the JSON to an approved private directory and import it into the machine's observation register. The supplied metadata remains unverified and does not establish account access, active use, negotiated KEX or session signature algorithms. To create a migration asset, explicitly review the selected signature-key draft and supply the missing assumptions. SSH public-key acquisition passed [Windows qualification 48142218072](https://github.com/mmxb88/QryptPath/actions/runs/48142218072), 39 tests including real RSA, ECDSA and Ed25519 keys. The legacy DSA parser remains unqualified and its dependency is deprecated.

## One-shot authorized local acquisition

Create a UTF-8 JSON manifest that lists only sources you are authorized to inspect, on the machine where the collector will run. Example for Debian/Ubuntu (adapt the paths and aliases to your own authorized machine):

```json
{
  "schema": "qryptpath-local-collection-1",
  "tenant": "company-a",
  "machine": "server-a",
  "tasks": [
    {"kind": "python"},
    {"kind": "dpkg", "path": "/var/lib/dpkg/status"},
    {"kind": "public-certificates", "path": "/etc/ssl/certs/ca-certificates.crt"}
  ]
}
```

On Windows, a task can be `{"kind":"windows-certificates","location":"LocalMachine","store":"Root"}`. SSH tasks specify `{"kind":"ssh-public-keys","path":"/absolute/public-key.pub"}`. All input paths must be explicit absolute paths in an approved local filesystem; mapped drives and mounts are not independently verified as local. No arbitrary commands, recursive discovery, elevation, remote execution or automatic network scanning are supported. Run with the candidate Python source and required dependencies:

```sh
python -B -m qryptpath.offline_collection manifest.json --authorized --output server-a.qpr
```

Enter and confirm a passphrase in the interactive terminal. The collector publishes a new encrypted register only after all selected collectors succeed. It does not produce intermediate plaintext snapshot files or retain credentials. A failed task aborts publication rather than silently claiming completeness. The manifest itself remains plaintext and needs appropriate access protection. Use unique, operator-assigned aliases and the same tenant alias for machines belonging to one inventory.

In the editor, open **Registre des observations… → Fusionner un registre chiffré…**. Confirm authorization, choose a collected QPR and enter its passphrase. The original register is unchanged on authentication, validation or size failure. Exact duplicate sources are ignored; distinct machine aliases are preserved. Save the merged register as a new QPR. The existing per-register limits still apply. This is a one-shot collector, not a continuously running managed agent or remote deployment system. The one-shot collector and encrypted merge passed [Windows qualification 48145605529](https://github.com/mmxb88/QryptPath/actions/runs/48145605529) with 41 tests.

## Extended Windows PKI metadata

The local Windows certificate collector has an opt-in extended schema with public RSA/EC key size when supported, validity dates in UTC, the Basic Constraints CA flag and the declared Key Usage bit mask. Missing or unsupported values remain null. It does not establish trust, actual usage, certificate revocation, issuing CA identity or enrollment policy. No private key access is required.

For an authorized local store:

```powershell
python -B -m qryptpath.offline_pki --location LocalMachine --store Root --authorized --output pki.json
```

Import the JSON into **Registre des observations…** or include `{"kind":"windows-pki","location":"LocalMachine","store":"Root"}` in a one-shot manifest for direct encrypted output. The older certificate collector retains its original schema. Active Directory directory queries and enterprise AD CS enrollment templates are not part of this adapter. The extension passed [Windows qualification 48146478153](https://github.com/mmxb88/QryptPath/actions/runs/48146478153): 555 certificates observed, 548 reported public key sizes, and 42 tests. Unsupported sizes remain null.

## Certificate renewal and cryptographic review

The observation register now offers filters for expired certificates, certificates whose declared validity ends within 90 days, certificates not yet valid, unknown validity, classical algorithms, reported PQC and unknown algorithms. Refresh evaluates the declared validity interval against the local clock converted to UTC; the selected row details include the exact reference time. Expiration is strictly after the declared end instant. Certificates with unknown validity are not assumed valid. The review does not verify a chain, revocation, current deployment or ownership.

The classical review flag is independent of expiration. One reported classical public-key or certificate-signature algorithm is sufficient to request review; reported PQC alone is not a compliance or migration assurance. Counts represent normalized observations, including separate machines and stores, not unique application assets. Filtered views do not change the encrypted register or exclude observations from saving. The review layer passed [Windows qualification 48147577176](https://github.com/mmxb88/QryptPath/actions/runs/48147577176), 44 tests.

## AD CS certificate-template policy inventory

On a Windows machine with the Active Directory RSAT module, an authorized administrator can explicitly select a directory server and its Configuration naming context. The collector performs a bounded one-level read of the certificate-template container, using the current user's Negotiate authentication. It does not change templates, issue certificates, retrieve private keys, enumerate enrollment ACLs or request elevated privileges.

```powershell
python -B -m qryptpath.offline_adcs --server dc.example.test --configuration-dn "CN=Configuration,DC=example,DC=test" --authorized --output adcs-templates.json
```

Replace the example values with the authorized server and configuration naming context. The result contains a SHA-256-derived template identifier, schema version, declared minimum key size and recognized asymmetric and certificate-request hash algorithm fields when present in supported typed CNG policy records. Absent or unsupported properties remain null; legacy templates are not assumed RSA. Raw policy strings, security descriptors, directory names and credentials are not exported. Import the snapshot under an operator-defined forest alias into the observation register. The review flags declared classical algorithms, not actual issued certificates or active enrollment rights.

References: [MS-CRTD minimum key size](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/58943ff1-024f-46f3-8a6f-baae06de8351), [MS-CRTD syntax option 2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-crtd/c55ec697-be3f-4117-8316-8895e4399237), [MS-WCCE policy processing](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/b083a3c4-f57e-4925-b3f8-3dba81dae946).

The offline adapter and PowerShell policy projection passed [Windows qualification 48149391506](https://github.com/mmxb88/QryptPath/actions/runs/48149391506), with 45 tests. Tests use synthetic directory objects only; a real authorized domain with AD CS is required to qualify live connectivity, directory permissions and actual policy representation. No directory connection is performed by CI. The collector now verifies the selected server's RootDSE configurationNamingContext and namingContexts, then reads the exact certificate-template container and requires objectClass=container before bounded one-level enumeration. Missing containers and directory errors must not appear as a successful empty inventory. The [Windows PowerShell scope qualification 48179036576](https://github.com/mmxb88/QryptPath/actions/runs/48179036576) passed at `16d6aae959cfa9feab2e53182756787c92bedd11` using an isolated synthetic ActiveDirectory module: eleven cases, two accepted and nine refused. All refused cases returned exit code 2 and zero stdout bytes; no-consent performed no directory calls, naming-context mismatches stopped before container reads, and container failures stopped before enumeration. Both successful snapshots passed the actual Python parser. Independently downloaded [artifact 16226615131](https://github.com/mmxb88/QryptPath/actions/runs/48179036576/artifacts/16226615131) contains three files, 889 bytes, SHA-256 `f206e46ad0a07df9c8e5cc60e6fbab1af0c87fb31848c756e62022d7a518da5f`, with clean CRCs. The preceding test run 48178592393 failed due to the synthetic PowerShell wrapper not propagating the child script's exit code; the corrected wrapper explicitly propagates it. This is native execution of the actual collector against a test double, not live AD/RSAT qualification. A successful empty result does not establish forest-wide completeness or visibility of all templates under directory ACLs.

## Fingerprint correlation

Select **Regrouper par empreinte** in the observation register to switch from the individual-observation table to the correlated view. The view groups reported X.509 certificate fingerprints from certificate stores, public certificate files and TLS observations. SSH public-key fingerprints occupy a distinct namespace. All normalized occurrences, source hashes and machine aliases are retained. Select a group to examine the original observations and contradictions in reported OIDs, key sizes, validity intervals and other comparable metadata.

The correlation uses exact reported SHA-256 fingerprints, not similar names, and does not authenticate imported metadata. A TLS observation may have been made from a different machine than the endpoint. A matching certificate is not proof of shared private-key custody, application dependency or simultaneous deployment. Conflicting reports are preserved rather than overwritten. Grouped views do not alter the register; filters apply only in the individual-observation view. Package-to-process and AD CS policy-to-certificate relationships are not inferred automatically. The correlation view passed [Windows qualification 48150617658](https://github.com/mmxb88/QryptPath/actions/runs/48150617658), with 47 tests.

## CycloneDX 1.6 CBOM export

Use **Exporter CBOM CycloneDX…** in the observation register to write a new JSON document. The projection includes the entire register regardless of current filters. The output uses CycloneDX 1.6 cryptographic assets for reported X.509 certificates, SSH public keys, signature algorithms and TLS protocol observations. Reported installed packages and mapped libraries are represented as library components; mapped libraries do not acquire guessed versions. AD CS template policies and refused TLS observations remain metadata rather than fabricated assets. QryptPath properties preserve source digests, normalized observations and reported fingerprint conflicts. Conflicting certificate or key metadata are not projected into definitive algorithm references or validity fields. No guessed application dependencies, private key values, security strength, vulnerabilities or certification claims are emitted.

The export is plaintext and contains confidential aliases, endpoint names and fingerprints. Explicit consent and a new private output path are required. The native registry remains encrypted separately. The target schema is [CycloneDX 1.6](https://github.com/CycloneDX/specification/tree/55343ba19dee1785acf1ce9191540d5fd7b590db/schema), selected for CBOM interoperability; the candidate passed [official schema validation 48153507778](https://github.com/mmxb88/QryptPath/actions/runs/48153507778) on six projected synthetic components and [native Windows qualification 48153443653](https://github.com/mmxb88/QryptPath/actions/runs/48153443653) with 48 tests. Independent CycloneDX CLI v0.33.1 JSON validation passed for an expanded seven-component synthetic export in [run 48172380159](https://github.com/mmxb88/QryptPath/actions/runs/48172380159). The same tool converted JSON to XML, but its own XML validator rejected the generated output at line 39: an optional executionEnvironment element carried xsi:nil even though it is not nillable. Inspection of the downloaded [evidence artifact 16221124096](https://github.com/mmxb88/QryptPath/actions/runs/48172380159/artifacts/16221124096) (SHA-256 38abf4a7cbfb758260ef9ff97db9381edf56406e5e7cf9dbcfddc213fbdf0330, CRC clean) also identified xsi:nil on implementationPlatform and unexpected zero-valued classicalSecurityLevel and nistQuantumSecurityLevel elements in the ED25519 algorithm. These fields were absent from the original JSON and must not be invented by QryptPath to accommodate the external converter. The tool reported version 0.33.1+b3cfa4b0edc356dad07e0b6e7ab6da0a94af0246; the official Linux executable asset 487571062 was digest-checked against bfc8b2538da86fe239bc53658bbb63c1c8c510a293c1e6891aa5bea5d3c58746, now hard-pinned. Follow-up qualification separately records direct JSON reserialization and JSON/XML/JSON conversion, including diagnostics for invalid intermediate files. The follow-up diagnostic [48172722023](https://github.com/mmxb88/QryptPath/actions/runs/48172722023) reproduced the defect in both JSON-to-JSON and JSON-to-XML-to-JSON reserialization. The original JSON passed; both resulting JSON documents failed the independent CLI schema validator, as did the intermediate XML. Both round trips preserved the seven component references and checked provenance properties but modified two cryptographic assets: ED25519 gained classicalSecurityLevel=0 and nistQuantumSecurityLevel=0, and the SSH public key gained state="null". The invalid XML contained two xsi:nil fields. Neither zero-valued security levels nor a key state was reported by QryptPath. The six-file [diagnostic artifact 16223681029](https://github.com/mmxb88/QryptPath/actions/runs/48172722023/artifacts/16223681029) was independently downloaded, SHA-256 verified (6c88d4e9e4c31c61c66f6b56d0569890bf81dea187f0cdaf008869505e444773) and CRC checked. The job intentionally failed the full admission gate; JSON validation alone is qualified for this synthetic fixture. Preserve and consume the original JSON, not the reserialized outputs. Full conversion interoperability and enterprise import remain unqualified; do not use unvalidated converted XML or JSON as evidence. A separate [CycloneDX Python Library 11.12.0 qualification 48173501247](https://github.com/mmxb88/QryptPath/actions/runs/48173501247) successfully imported seven components and produced schema-valid JSON directly and via XML. Its strict initial comparison failed only because the certificate timestamps changed from Z to +00:00 (the same UTC instants). The independently downloaded six-file artifact 16224095494 passed SHA-256 (f2f0f7d6776aa44f9032db93425212d83998e8876e848a40ba66bec283843a87) and CRC checks. Both reserialized documents also contain a generated document UUID, timestamp and seven dependency graph nodes with no edges; no new cryptographic values or dependency edges were observed. Empty dependency nodes can nevertheless be interpreted as absence of dependencies rather than unknown coverage, so the original JSON remains authoritative. The next qualification normalizes only timezone-aware certificate timestamps, compares complete component objects, restricts generated document fields, rejects any dependency edges and validates XML using the Python library's XML schema validator. It is scoped to this synthetic fixture, not arbitrary enterprise ingestion. The tightened [qualification 48173800564](https://github.com/mmxb88/QryptPath/actions/runs/48173800564) succeeded at e26c46d7bf7231014d5dc9806c3290bc860abe30: independent parsing (7 components), JSON semantic parity, XML schema validation and XML-to-JSON semantic parity all passed, with no reported schema errors or semantic differences. The six-file [evidence artifact 16224250622](https://github.com/mmxb88/QryptPath/actions/runs/48173800564/artifacts/16224250622) was downloaded and independently checked: 9,859 bytes, SHA-256 3c7928bd0dc3b5f3960ac22a28e3da96f659822fb1915cf4e948d53a5ab16207, clean ZIP CRCs. Both reserialized JSON files have identical SHA-256 6c7546a4f66daef5ec5ca7fadf3cf0dbffc21e7ff24b55214d5bb55f6cf04f02. The consumer-generated UUID, timestamp and empty dependency nodes are explicitly allowed by the fixture comparison, not assertions originating in QryptPath. The original JSON remains authoritative. CLI v0.33.1 conversion remains blocked. No claim of production ingestion or binary redistribution is made.

## Consolidated frozen Windows candidate

The new frozen qualification checks the complete current standalone source in a clean, hash-locked Windows build environment, opens all seven acquisition views, verifies the encrypted register round-trip and duplicate merge, exercises fingerprint correlation and CBOM export, and verifies that all three collector PowerShell scripts are bundled. Six native synthetic window captures are required (dashboard, timeline, comparison, editor, register, correlation). The installer laboratory also checks payload hashes, diagnostic parity, refusal to overwrite an existing installation directory, and preservation of operator data on removal. No binary is published by this workflow; only laboratory evidence is retained. The [consolidated qualification run 48154128840](https://github.com/mmxb88/QryptPath/actions/runs/48154128840) passed: 48 source tests, 83 runtime files, seven acquisition windows, encrypted registry round-trip, duplicate merge, CBOM projection, installed diagnostic parity, existing-directory refusal and preservation of user files. Evidence artifact 16212970319 (SHA-256 2c3e0c0ece479cfb0d24bbcc9beca6a5f8dfec5dced382dfc52bfc48e62d5322) was retrieved and its six captures visually inspected. Dashboard, timeline, comparison and editor appeared readable; register and grouped correlation views clipped the privacy footer and close control. The follow-up candidate reserves footer space, adds a detail scrollbar and localizes group labels and occurrence counts. The compact layout passed [frozen qualification 48154914359](https://github.com/mmxb88/QryptPath/actions/runs/48154914359), again with 48 tests and 83 runtime files. Evidence artifact 16213020960 (SHA-256 adeb7b4eea0a31c38bbfd006f01756ff2bb63a44c38f0a7f494d445d79c5d446) was independently retrieved, the diagnostic confirmed register_footer_visible=true, and both corrected register/correlation captures were visually inspected: the footer, close button and scrollable details are visible. Fingerprint columns remain width-limited; full values can be examined through row details. A successful laboratory build is not authorization for redistribution or proof of live AD CS connectivity.

## Standalone distribution review

The distribution evidence helper now accepts an explicit offline-planner profile and binds the exact 83-file-class frozen runtime inventory (actual count determined by each build), executable digest, ten hash-locked wheels, native PE inventory, embedded PyInstaller and base-library module names, and extracted notice candidates. It retains evidence outside the runtime without modifying the package. Repository historical notices are candidates only. Wheel and runtime byte matches do not establish license sufficiency, module names do not establish code origin, and native/transitive Rust, Python, Tcl/Tk, OpenSSL and Microsoft redistribution obligations still require review. The candidate review does not authorize commercial redistribution or imply an independent workstation test. Prefer a portable distribution after review; no new installer or binary has been published.

## Independent workstation admission

The first distribution audit run [48155467432](https://github.com/mmxb88/QryptPath/actions/runs/48155467432) passed the 48 source tests and frozen executable diagnostic but failed at the receipt admission step. The previous runtime receipt exposed `native_window: null`, despite the successful native-window exercise. The workflow now records a boolean derived from successful native process closure. The strict review helper still refuses anything other than a true native-window flag. The corrected audit [48156485118](https://github.com/mmxb88/QryptPath/actions/runs/48156485118) passed with 48 tests, 83 runtime files, 69 native entries, 246 embedded modules, 155 base-library entries and 47 notice candidates (28 wheel, 19 repository). Artifact 16213056892 was downloaded and SHA-256 verified as b3cde25ec40221f4dfe32ace80a1d2dc89ae4ab7ebe88b84f52ea0de8d78a64c. This is technical evidence, not legal clearance. The inspected manifest contains exactly 45 Microsoft runtime files, including one VCRUNTIME DLL matching the Python installation. The remaining unmatched native executable is generated by PyInstaller. The new standalone derivative omits the exact 45-name reviewed set, retains 38 unchanged files, and requires identical synthetic diagnostics with a system-only PATH. It passed [portable qualification 48157259938](https://github.com/mmxb88/QryptPath/actions/runs/48157259938): 38 retained files, 45 omitted Microsoft runtime files, identical synthetic diagnostic, and unchanged original package. Artifact 16213831234 was retrieved and SHA-256 verified as b8de5eef541629be3f067b351e0bf22c12933ed566921ae1e99be7d423ed32fd. Compatible installed Microsoft VC x64 runtime and independent workstation testing remain prerequisites. A separate offline inspection of the exact current and historical evidence ZIPs verified byte continuity of all 23 retained native dependencies (excluding the generated executable), identical cryptography wheel SHA-256 and Rust native binding, 33 registry crates with 64 notice files, the OpenSSL 4.1.1 license, and 47 current wheel/repository notices: 112 candidate notices in total. The new review_offline_planner_notice_continuity.py helper additionally requires two exact historical Tcl supplemental notice source blobs (114 candidates); the full helper has not yet been executed. Technical continuity is not license clearance. The candidate set still includes historical and build-only notices that require applicability review. No binary distribution authorized.

A separate source-build helper, `packaging/windows/qualify_offline_planner_workstation.py`, can qualify an exact reviewed commit on an independent Windows workstation, using a standard-user CPython 3.14.10 AMD64 session, Git, a reviewed private output directory and hash-locked wheels. Run from a trusted checkout, using an approved commit (the previously frozen-qualified layout candidate is shown):

```powershell
py -3.14 packaging/windows/qualify_offline_planner_workstation.py
py -3.14 packaging/windows/qualify_offline_planner_workstation.py --run --source afe66871080544c4062f7bd7f40911649f9db2a8 --output "$env:LOCALAPPDATA\QryptPath-Qualification-01" --private-acl-confirmed
```

This creates a fresh source checkout and local build, checks bundled collectors, runs the exact frozen synthetic diagnostic and writes a receipt with the executable and runtime file hashes. The output directory must not exist beforehand. Network access is limited to source and wheel acquisition by the build commands. No live inventory is collected by the diagnostic. The helper also derives a separate 38-file runtime from the fresh local build, refuses any difference from the exact 45-name Microsoft omission set, checks full/portable diagnostic parity using a system-only PATH, and records both inventories in the v2 receipt. This is a locally rebuilt runtime, not the exact historical 155-file notice ZIP. The helper has not yet been executed on an independent workstation; this procedure is not a clean-system compatibility claim or redistribution clearance. Manual usability evaluation and review of the exact intended distributable bytes remain required.

## Notice-bearing portable laboratory ZIP

The frozen workflow now retrieves three immutable nonbinary evidence archives, verifies historical notice continuity including the two Tcl supplemental notices, compares the fresh portable runtime against the qualified 38-file reference, and refuses changes outside the generated executable and Python base archive. It assembles a new portable archive containing 38 runtime files, 114 notice candidates, a project license, a laboratory readme and a notice review manifest (155 files expected). Every extracted file must match its pre-ZIP size and SHA-256; the extracted executable must reproduce the full synthetic diagnostic under a system-only PATH. Only evidence is uploaded, not the executable or portable ZIP. The candidate remains unsigned, requires a compatible installed Microsoft VC x64 runtime, and is not authorized for redistribution or production. The original historical notice artifacts had finite retention. Exact copies are now stored in a dedicated Git evidence branch and remain digest-pinned; missing or changed bytes block the build.


The [notice-bearing ZIP qualification run 48159162381](https://github.com/mmxb88/QryptPath/actions/runs/48159162381) completed successfully on source `dde82be4e837d67c1048c31efe76123589d06dfb`. Its job log records 155 archive members, 114 notices, 38 retained runtime files, 23 unchanged native dependencies, successful extracted diagnostic parity, and archive size 17,375,514 bytes with SHA-256 `9c550d2d76cd5f756a7dbf59b8e063cc81776a97eaa7351062495860e24eff30`. The [evidence artifact 16214743167](https://github.com/mmxb88/QryptPath/actions/runs/48159162381/artifacts/16214743167) has reported digest `8a6cef3d4878fa1dd926ef6909fcaae6dfdd19560f7e00b87cfc39412bd2c8ec` and expires on 2026-12-22. All four evidence archives were subsequently downloaded and their SHA-256 values independently recalculated; all matched. CRC and archive-member checks passed, including the nested notice-only ZIP. The actual portable binary ZIP remains unpublished and was not independently downloaded. No executable or ZIP was published.

### Outstanding redistribution admission

| Scope | Verified evidence | Required before clearance |
| --- | --- | --- |
| Project | Repository MIT license | Preserve copyright and license in exact release |
| CPython 3.14.10 and bundled standard library | Native and embedded-module inventory | Map applicable PSF and third-party notices to retained bytes |
| Tcl/Tk | Two digest-pinned supplemental notices and unchanged native files | Review both core and bundled script/module obligations |
| cryptography 51.0.1 and OpenSSL | Wheel/native digest continuity; historical OpenSSL notice | Confirm applicable license terms, attribution and native provenance |
| Rust dependencies | 33 historical crate records and 64 candidate notices | Map actual linked code to license terms and resolve any source/notice obligations |
| PyInstaller 6.22.3 and other locked wheels | Ten hash-locked wheels and extracted notices | Distinguish bundled runtime from build-only dependencies; verify applicable bootloader exception and obligations |
| Microsoft runtime | Exact 45-name omission set, system-only PATH diagnostic | Verify independent Windows compatibility and document official runtime prerequisite; no redistribution of omitted files |
| Distribution process | Digest-checked extraction and synthetic execution | Obtain documented license review of intended bytes, independent workstation and manual GUI evaluation; assess signing and release security |

The three historical CI inputs (artifact IDs 16213831234, 16098233526, 16100238419) and the latest evidence artifact (16214743167) were preserved byte-for-byte by [run 48164026623](https://github.com/mmxb88/QryptPath/actions/runs/48164026623) in the dedicated [evidence commit 341d6b9](https://github.com/mmxb88/QryptPath/commit/341d6b919a4d983c435223de6c170e412711bcc5). The frozen workflow now fetches that exact Git commit instead of expiring artifact URLs and verifies the original SHA-256 values before assembly. The evidence branch contains only the four non-executable archives and a manifest; no release or distributable was published. This table is a technical review checklist, not legal advice or a redistribution grant.

The recovered Rust review records 33 registry components with license expressions: 25 MIT/Apache-2.0 alternatives (either order), two BSD-3-Clause, two MIT, one Apache-2.0, one Apache-2.0 OR GPL-2.0-only, one Apache-2.0 WITH LLVM-exception, and one (MIT OR Apache-2.0) AND Unicode-3.0. Seven additional local cryptography components declare Apache-2.0 OR BSD-3-Clause; internal upstream lock versions differ and require explicit provenance reconciliation. These are recorded declarations, not a conclusion about linked code or a license election. Retained native dependencies also include distinct CPython OpenSSL DLLs, libffi, Tcl/Tk, libtommath and zlib; the Rust OpenSSL license alone is insufficient evidence for the CPython DLLs.

### Native provenance and current standalone scope

The permanent-input rebuild [48164210851](https://github.com/mmxb88/QryptPath/actions/runs/48164210851) passed all stages on `24d1b45938fae16dd64a38fe727c91483e3373c2`, including 48 source tests, three preserved archive SHA-256 checks, 23 unchanged native files, 155 ZIP members and 114 notice candidates. The new laboratory ZIP is 17,376,267 bytes, SHA-256 `a7e06accc94b39c23c297aa53386f635a990720c2ac573d4f75c8531cdfddc93`. Only evidence artifact 16218891597 was uploaded (reported SHA-256 `d95245b2cc2e990c48588390565d394446db60f2b8cc043a97d2c49103038921`).

Independent inspection of preserved artifact 16214743167 found 24 retained PE files: one generated executable, 21 byte-matched CPython installation files, and two wheel-matched native extensions (cffi and cryptography). The PYZ inventory contains 150 standard-library-name candidates, 40 project-name candidates and 56 cryptography-name candidates; base_library.zip contains 155 standard-library-name candidates. These name classifications do not prove byte-level source origins.

| Retained native group | Candidate notices and review |
| --- | --- |
| QryptPath.exe | Project MIT; PyInstaller COPYING, including bootloader exception, runtime loader and Apache-2.0 runtime-hook terms; inspect exact combined executable and any modified files |
| python3.dll, python314.dll, _queue.pyd, _socket.pyd, select.pyd, unicodedata.pyd | CPython PSF and bundled applicable notices |
| _bz2.pyd, _decimal.pyd, _lzma.pyd, _zstd.pyd | CPython plus candidate bzip2, mpdecimal, xz and zstd notices respectively; exact embedded versions need provenance |
| _ctypes.pyd, libffi-8.dll | CPython and libffi candidate notice |
| _hashlib.pyd, _ssl.pyd, libcrypto-3.dll, libssl-3.dll | CPython OpenSSL DLL provenance; do not substitute the cryptography Rust OpenSSL license evidence |
| _tkinter.pyd, tcl90.dll, tcl9tk90.dll, libtommath.dll, zlib1.dll | Tcl/Tk, libtommath and relevant zlib notices; review exact versions and embedded components |
| _cffi_backend.cp314-win_amd64.pyd | cffi wheel license; assess any statically linked dependencies |
| cryptography/hazmat/bindings/_rust.pyd | cryptography wheel licenses, linked OpenSSL and Rust component review |

The historical repo-ATTRIBUTION.txt refers to the older MSP Pilot and SQLCipher. Neither SQLCipher nor its Python binding is identified in the current standalone native, PYZ or base-library inventories. Preserve the historical notice as evidence but do not use it as the final standalone attribution. The 114 notices remain candidates, including build-only and historical material. A final release-specific attribution must be reviewed separately. New CI collection records PE version resources and distinct OpenSSL versions reported by the build environment; these are provenance aids, not proof of static linkage or legal clearance.



### Current standalone attribution review

Native provenance qualification [48164644316](https://github.com/mmxb88/QryptPath/actions/runs/48164644316) succeeded. Evidence artifact [16218933002](https://github.com/mmxb88/QryptPath/actions/runs/48164644316/artifacts/16218933002) was downloaded, independently SHA-256 verified (`447c283096f124060370cb25b516769b83f5bd2c6371f97370611eb3de2be983`) and passed ZIP CRC checks. The report records CPython 3.14.10, OpenSSL 3.5.9 for CPython (also reported by both retained OpenSSL DLL version resources), Cryptography 51.0.1 with OpenSSL 4.1.1, Tcl/Tk 9.0.4, mpdecimal 4.0.0, CPython zlib compatibility version 1.3.1.zlib-ng and separate zlib1.dll file version 1.3.2. The compatibility version alone does not identify the precise zlib-ng upstream release. Version resources and build-environment probes are not proof of upstream provenance or license sufficiency.

The laboratory assembler now binds the native provenance receipt to the exact retained file hashes and rejects changes in the observed versions above. It adds a standalone-specific attribution index to the existing THIRD-PARTY-NOTICES/REVIEW.json and clarifies its scope in LAB-README.txt without deleting notices or increasing the expected 155-file ZIP count. Independent classification of the preserved 114 notice paths using these rules yields one project license, 21 runtime notice candidates, 65 linked-dependency notice candidates, 22 build-tool notice candidates and five historical/non-current attribution entries. All remain preserved; these categories are review aids, not legal determinations. The earlier MSP attribution, SQLCipher, its binding, SQLite and the nonmatching OpenSSL 3.5.10 notice are marked historical, not asserted as components of this standalone product. The attribution references are checked for presence; exact upstream release reconciliation and review of applicable terms remain outstanding. Qualification of the new assembler must pass separately before its output is admitted.


The attribution-bearing ZIP qualification [48165254073](https://github.com/mmxb88/QryptPath/actions/runs/48165254073) passed on `d24c58bcbf5ad66c1ff35bc6f380f39596e9667c`: 48 tests, 24 native provenance rows, 114 notices and 155 ZIP files (17,377,938 bytes, SHA-256 `0fe341d0c69fa8f4bf5e1aaa89199e3b7e60c826ae7aa47c34a1e12ce96b6231`). Artifact 16219227438 was downloaded and its SHA-256 independently verified as `1fa1bf1f02e38a86d2bc13fee7604424bb34756d07b463663e379bb6807ce5f5`; ZIP CRC checks and five diagnostic JSON parity checks passed. The exact standalone attribution JSON was independently reconstructed from the preserved receipt, notice paths and native provenance, using Windows CRLF serialization. Its 29,572 bytes match the recorded SHA-256 `a220f26dd7ba8e60383c6b773dc03322a11c8b94c8340292916d35cfe1bdf0ae`. The five group counts are 1, 21, 65, 22 and 5 as documented above. The workflow now retains the actual extracted attribution JSON and verifies its size and hash against the ZIP receipt before uploading evidence; this removes the need for reconstruction for future builds.

Outstanding native provenance gaps include versionless libffi and libtommath PE resources and the exact embedded versions in _bz2, _lzma and _zstd. Those extensions report the CPython version, not the linked component version. The XZ candidate COPYING file describes mixed licensing and requires checking applicable individual source files; the CPython LICENSE candidate is not a substitute for every embedded third-party notice. The zlib-ng compatibility version does not identify the exact upstream release. Do not treat any of these remaining candidates as cleared merely because their text and hashes are preserved.


### Exact CPython source configuration and notice continuity

The attribution retention qualification [48167315002](https://github.com/mmxb88/QryptPath/actions/runs/48167315002) passed all stages. Artifact 16221640634 (69 entries, 423,864 bytes) was independently downloaded, SHA-256 verified as `1ab4e7fadd73b02faa505b264781d9e76458765ad69953f99bcb2efbe17ab9f2` and CRC checked. Its actual extracted standalone attribution JSON is 29,572 bytes, SHA-256 `6ff504036ff779f594240e18b055eab1ad5a9d24a7cb09403600a0991180e8ae`, identical to the receipt. The laboratory ZIP is 17,377,628 bytes with SHA-256 `ff9c2b4d2c0fc69efdfb7e6d7bb84de1fdf735ab0cb6aae1d387f1112dbb70ce`; it was not published.

Source review used CPython tag v3.14.10 resolved to [b703b2c5e704341d61e367b9b940b77ed11dded0](https://github.com/python/cpython/tree/b703b2c5e704341d61e367b9b940b77ed11dded0), not the moving main branch. The reviewed [get_externals.bat](https://github.com/python/cpython/blob/b703b2c5e704341d61e367b9b940b77ed11dded0/PCbuild/get_externals.bat) and [python.props](https://github.com/python/cpython/blob/b703b2c5e704341d61e367b9b940b77ed11dded0/PCbuild/python.props) identify the following default Windows dependency versions. Individual project files confirm the relevant compile/link configuration. The source-dependency commits and exact Git blob IDs below were retrieved through GitHub. The Git blob hashes were independently recomputed over the actual notice bytes in the qualified evidence ZIP; seven copies (including the duplicate Tcl libtommath supplement) match.

| Dependency | Source configuration | Exact cpython-source-deps commit | Notice Git blob |
| --- | --- | --- | --- |
| bzip2 1.0.8 | _bz2.vcxproj | [0530199](https://github.com/python/cpython-source-deps/tree/05301997b2f9590f49c672cf3dfd3d3dfa7ad521) | LICENSE: 81a37eab7a5be1a34456f38adb74928cc9073e9b |
| xz 5.2.5 | _lzma.vcxproj / liblzma.vcxproj | [c6bc0c6](https://github.com/python/cpython-source-deps/tree/c6bc0c612605622aaef101a33a751f9de2ecc193) | COPYING: 20e60d5b2427334e1fec6701e7c5ad0da0bc8a5d |
| zstd 1.5.7 | _zstd.vcxproj | [eef946a](https://github.com/python/cpython-source-deps/tree/eef946ae8cf1591c0e5cc5f43486210768647c2e) | LICENSE: 75800288cc243f164b9d130f125e2ffae28f8e39 |
| zlib-ng 2.2.4 | zlib-ng.vcxproj | [a502e04](https://github.com/python/cpython-source-deps/tree/a502e047655c31db29601def76ad6539acacf43d) | LICENSE.md: e866d7ac18620a2229727e3a0512ab688176cbd8 |
| libffi 3.4.4 | _ctypes.vcxproj imports libffi.props | [73b247f](https://github.com/python/cpython-source-deps/tree/73b247f34ef3ae1859b8c2c34d321d34ebc5db15) | LICENSE: 75d1bce11f9118ccfd96b24a2e49af078da1b469 |
| libtommath 1.3.0 vendored in Tcl 9.0.4.0 | Tcl source snapshot makefile_include.mk and CMakeLists.txt | [53c758c](https://github.com/python/cpython-source-deps/tree/53c758cbf2cc178b359abc03fdd912c5e66ed74f) | libtommath/LICENSE: b23b3c8672b1937923c7f800b5f1d0ddd1c6cc28 |

Reviewed CPython Git blobs: get_externals.bat bc187e7d5653e89ac5818903dedb22bff5c34a7b; python.props e255ac58c98d3ce14a7df66eaa24d3594f13d170; _bz2.vcxproj e0dc6ec187a08d4b7afe95ccfee47b36760f89ce; _lzma.vcxproj 40107d4b76cd53b339a1acba0885e72449743f6b; liblzma.vcxproj 9793869232849596ef99413d7737ac8a73549d12; _zstd.vcxproj 6f91b8d05cca20b7eb648c6a8b906ed086cf2eb6; _ctypes.vcxproj 63d5fa49cd4e17acd12ac8392e68f443b1e0f59a; tcltk.props 1ab8e96122aa2a999584ad6fbc7a40659f3e9bd5; zlib-ng.vcxproj de1698ae718473a43da20965c4229bb0d71583e7. Tcl vendored makefile_include.mk df51a1238e039ce705f9efa75eaa181a18d6726c and CMakeLists.txt 0b84e7959def971483775e582acdd692f4d3e12c both declare libtommath 1.3.0.

This resolves the source-configuration version and notice-text questions for these components, but not a complete source-to-binary build attestation: default project settings can be overridden and the PE metadata does not attest to every statically linked source. XZ COPYING describes liblzma as public domain, but other parts of XZ have different terms. Review the actual compilation units and applicable license headers, including bundled helpers, before making a license conclusion. No release authorization is granted.


### XZ/liblzma source-level review

The dedicated [XZ source review run 48169526058](https://github.com/mmxb88/QryptPath/actions/runs/48169526058) passed on `e20296b0394bec9cfd10edb2483aabdde5ed58e9`. It inspected the exact pinned CPython and XZ source snapshots and verified the expected liblzma project and COPYING Git blobs. The project declares a static library with 73 C translation units and 67 headers. The [evidence artifact 16220972094](https://github.com/mmxb88/QryptPath/actions/runs/48169526058/artifacts/16220972094) was independently downloaded, SHA-256 verified (`d02da8022378c3e4fdf7309ea8a320a7b133e11c89240ce137d108c96bec38be`), and CRC checked.

| Declared source class | Explicit public-domain reference in scanned header | No explicit license in scanned header |
| --- | ---: | ---: |
| C compilation units | 71 | 2 |
| Headers | 60 | 7 |
| Total | 131 | 9 |

No GPL/LGPL reference was detected in the scanned headers of these 140 declared files. This is a bounded header scan, not a complete legal analysis or evidence of actual linker output. The upstream COPYING document separately describes liblzma as public domain, with different terms for other XZ utilities and build scripts.

The nine exceptions were inspected individually: seven generated lookup-table files (fastpos_table.c, price_table.c, both CRC32 tables, both CRC64 tables and lz_encoder_hash_table.h), a small include-selection header (tuklib_config.h) and the MSVC liblzma configuration header (windows/vs2019/config.h). The four referenced table generators explicitly declare public-domain status in the same pinned XZ snapshot: fastpos_tablegen.c (Git blob d4484c82d0b51fd8911a5eb639ef242af5da92dd), price_tablegen.c (bf08ce39d7e5922a898e5909eca33c9ecca6acf2), crc32_tablegen.c (31a4d2751db2974d812dac730edd9472f56f54d8) and crc64_tablegen.c (fddaa7ed1400cecf74b3860e05cec629dc3f1169). Generator declarations support the provenance review but do not themselves constitute a separate license grant for generated outputs. The two configuration headers do not have explicit license declarations in the inspected excerpts.

The observed project configuration supports a narrower liblzma review rather than applying the XZ command-line utilities' licenses indiscriminately. The complete transitive include closure, compiler-added code, exact binary build attestation and legal review remain open. No redistribution authorization is granted and no Windows binary was rebuilt or published for this review.


### Cryptography, Rust and PyInstaller redistribution review

Independent inspection of the preserved Rust evidence archive 16100238419 and attribution qualification artifact 16221640634 verified both archive SHA-256 values and all ZIP CRCs. The exact [Cryptography 51.0.1 source commit](https://github.com/pyca/cryptography/tree/0221b028c126b682abadbc37f56f6ca2a2a453f3) was retrieved, including root Cargo.lock (Git blob 150984f06469d8d299a580ff7fbae9e31409e267) and Cargo.toml (ea363942e4787ef9cc69fbf55b1ddccd42d8c620). The 33 registry crate name/version/checksum triples in the lock exactly match all 33 historical registry records, with no missing or additional records. The eight workspace packages, including cryptography-rust itself, declare 0.51.1 in the exact lock and workspace manifest; the seven local SBOM components and SBOM root agree. This reconciles the historical upstream-lock internal-version discrepancy against this exact source tag. It does not reconstruct or attest to the compiler/linker invocation used for the wheel.

Both historical SBOM documents match the retained runtime file SHA-256 values: cryptography-rust.cyclonedx.json (07209067e21905b499e4767ae9b5b4e8088dcca66839f41803a02fa5c6f8f079), sbom.json (1e43e96d167e985cabccdd7fd6dd5f50b02075a4f9758ef7f4b244d0622e90e1). The reviewed wheel SHA-256 is 4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854; its retained _rust.pyd SHA-256 is 2ae1a27cbab160132751b03aea62b83a397ba1c050e17e786204c1061dc3468b. All 64 Rust notice bytes match the historical records and the preserved standalone candidate notices. The Rust SBOM has 41 graph vertices including the root, 86 dependency edges, all references resolved, and all vertices reachable from the root. Of the 40 listed components, 33 are marked required and seven excluded (cc, find-msvc-tools, pkg-config, pyo3-build-config, shlex, target-lexicon, vcpkg). Its metadata explicitly says all targets; these scope labels and graph edges are not proof of final linked code. Preserve all notices pending review, including for procedural macros and build tools.

| License-specific issue | Technical review result / action before release |
| --- | --- |
| Cryptography and eight workspace packages | Dual Apache-2.0 or BSD-3-Clause terms confirmed; preserve all three wheel license files and applicable copyright notices. A license election has not been legally approved. |
| self_cell 1.3.0 | Declared Apache-2.0 OR GPL-2.0-only, not an AND expression; Apache alternative is a candidate for review, not an approved election. Both license texts retained. |
| unicode-ident 1.0.27 | Declares (MIT OR Apache-2.0) AND Unicode-3.0; retain the Unicode notice independently of the chosen alternative. |
| target-lexicon 0.13.6 | Declares Apache-2.0 WITH LLVM-exception; SBOM scope excluded, but retain its notice until actual build scope is established. |
| OpenSSL | CPython 3.5.9 and cryptography 4.1.1 are distinct build dependencies. The preserved notice bytes happen to be identical (SHA-256 7d5450cb2d142651b8afa315b5f238efc805dad827d91ba367d8516bc9d49e7a); preserve separate component attribution. The wheel's OpenSSL SBOM reports Windows win64, no-shared and no-zlib among its flags; these are supplier metadata, not an independent linkage attestation. |
| PyInstaller 6.22.3 | The exact COPYING text includes a bootloader exception permitting combined executable distribution; separate distribution or modifications of covered files remain subject to GPL terms. Keep license text and review modifications and runtime modules. |
| PyInstaller community hooks 2026.10 | Standard hooks use GPL-2.0-or-later; runtime hooks use Apache-2.0. Retain full license and applicable notices; do not infer that build-only files are shipped from a wheel dependency alone. |

Five wheel notice files match official upstream Git blobs exactly (recomputed Git blob SHA-1 on preserved bytes): Cryptography LICENSE b11f379efe1504d235b4d2d42685ba5dc6af6e9f, LICENSE.APACHE 62589edd12a37dd28b6b6fed1e2d728ac9f05c8d, LICENSE.BSD ec1a29d34d6e419411c75523408aca72f705345c; [PyInstaller v6.22.3](https://github.com/pyinstaller/pyinstaller/tree/ecd7993d65c43b254f4e3f718e36d5b4a70a3ed5) COPYING.txt d6caec5ab5778c36bd7e26d8d7a48eba1ac23dee; [community hooks v2026.10](https://github.com/pyinstaller/pyinstaller-hooks-contrib/tree/0fd6da17a2c492c0bf75dc8b27fec1d4a2fca79c) LICENSE 99bef9e7dc1e29e876057749037f409516eb0509. Both PyInstaller license copies also match the repository candidates byte-for-byte.

The exact CArchive inventory lists 11 entries, including three runtime-hook name candidates: pyi_rth__tkinter, pyi_rth_inspect and pyi_rth_cryptography_openssl. Their respective pinned upstream source headers declare Apache-2.0 (Git blobs 48f3ef59ec117a17e89dd599e1eedd409ed473bd, 257599702ee78d243282474d39119c24f8a111ba, dbabe696f052af9fee00d9e6e6508fe803e88806). It also lists pyiboot01_bootstrap and four pyimod loader modules; review these with the bootloader exception. Matching names do not establish embedded bytecode provenance. No binary was rebuilt for this evidence-only review, no license election was authorized, and legal review, exact upstream binary build attestation and independent Windows qualification remain open.

### Expanded independent CBOM interoperability

The [two-fixture qualification 48177824412](https://github.com/mmxb88/QryptPath/actions/runs/48177824412) passed on `feece0da8cf8b104413afbbb5c29a6ca125de154`. CycloneDX Python Library 11.12.0 imported seven baseline components and eight components in a conflicting-certificate fixture. Both fixtures passed original JSON validation, complete component comparison with timezone-aware certificate timestamp normalization, generated-document metadata checks, XML schema validation and XML-to-JSON semantic comparison. Each rejected three deliberately altered negative controls (invented security strength, invented dependency edge and changed certificate validity instant). The conflicting certificate retained both observations and both conflicting fields (key_bits and not_after), without definitive certificate validity or signature algorithm fields. No schema errors or semantic differences were reported under the defined comparison policy.

The two archives were independently downloaded, CRC tested and SHA-256 checked; all ten file digests listed in the receipts matched. Baseline [16226466701](https://github.com/mmxb88/QryptPath/actions/runs/48177824412/artifacts/16226466701): 9,895 bytes, SHA-256 `0890be8e0e159ccd4db0bd0e4182d45aab746c021baf48b908ec75ef29600a1f`. Conflicting certificate [16226171099](https://github.com/mmxb88/QryptPath/actions/runs/48177824412/artifacts/16226171099): 10,712 bytes, SHA-256 `683d955da703e3ad20cb859ac7a6c6f762edb5d7075b78f1116375add3c5a50f`. Direct and round-trip JSON bytes are identical within each fixture. The consumer's generated document UUID, timestamp and empty dependency nodes remain explicitly scoped exceptions; the original QryptPath JSON is authoritative. The .NET CLI conversion remains unqualified. No real enterprise data or production system was accessed.

## CSV fields

| Field | Meaning |
| --- | --- |
| id | Unique pseudonymous asset identifier (letters, digits, underscore, period, hyphen; 1–100 characters) |
| role | key-establishment, signature, symmetric, unknown |
| algorithm | Reported algorithm token (unknown if missing) |
| duration_months | Assumed migration duration, integer 0–1200 |
| confidentiality_months | Declared confidentiality lifetime in months, integer 0–1200 or blank |
| criticality | Integer 1–5 |
| depends_on | Existing asset IDs separated by a vertical bar; blank if none |
| evidence | Pseudonymous reference token, not a verified attestation |

Limits: 4,000,000 input bytes, 10,000 assets and 100,000 dependency references. Circular or missing dependencies are refused. Use a local trusted directory; remote mounts and hostile same-account writers are outside the protection model.

## Practical and security boundaries

This profile reads an explicitly selected file and performs deterministic local analysis. Local inventory analysis makes no network requests and installs no service. The optional TLS acquisition mode makes one explicitly authorized endpoint observation. OS file access may nevertheless involve mapped or remote filesystems; use an approved local directory. Explicit read-only certificate discovery is available in the candidate editor. No unattended inventory collection, remediation, credential storage, customer authentication or multi-user isolation is supplied. Explicit `.qpp` project saves use password-derived AES-256-GCM authenticated encryption. Source CSV/JSON, editor JSON saves and report exports remain plaintext; encryption does not erase those files, guarantee secure memory wiping, or prevent replacement by an older authentic project. No automatic application persistence. Reports disclose the inventory and are not signed. The user remains responsible for access controls and handling of real confidential data. This is a planning aid, not a production security or compliance decision.

The synthetic-only safeguards of the separate advanced encrypted suite remain unchanged. The candidate was compiled and installed/uninstalled on a disposable Windows Server 2022 qualification runner; see [run 48121340028](https://github.com/mmxb88/QryptPath/actions/runs/48121340028). The installer has not been publicly released, signed, approved for redistribution or qualified on an independent workstation. Do not distribute the laboratory payload.

## Visual review (2026-12-08)

The four native synthetic screenshots in [artifact 16195466393](https://github.com/mmxb88/QryptPath/actions/runs/48121340028/artifacts/16195466393) were inspected. The original dashboard capture (1044 × 788) clipped the status and safety footer; the editor, timeline and comparator were readable but used basic Windows styling. A compact dashboard, reserved safety footer and unified theme are being qualified. The new rendering is not yet visually admitted. The screenshots contain synthetic inventory only. The ZIP SHA-256 is `4c43fe6356abed9864dfe5985175b20dde929436e2ecbcdc4656d702ba052bd5`.

