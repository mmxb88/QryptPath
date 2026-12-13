# UX02: bounded local cryptography inventory

The guided application invokes `qryptpath.local_crypto_inventory_ux02.collect_local(cancel=..., progress=..., authorized=True)` only after explicit local read-only consent. A cancellation raises `InventoryCancelled`; no partial output is shown. Cancellation is cooperative between native readers: the existing certificate subprocess is bounded to 25 seconds per source even if the interface dismisses results immediately. No extra job should run while it completes.

| Observed from Windows | Boundaries |
| --- | --- |
| CurrentUser CA store | Public certificate metadata only; existing packaged PowerShell collector opens the exact named store using ReadOnly and OpenExistingOnly. |
| LocalMachine Root store | As above. No personal My store, other user profiles, service key access, chain validation, or OCSP/CRL calls. |
| Seven Windows system DLLs | Existing native version APIs read only bounded version resources from allowlisted regular system files. No observed DLL is loaded or executed to inspect its version. System directory view follows the running process. |

PowerShell lookup uses the existing collector with profile disabled, no execution-policy bypass, and its SystemRoot value checked against the native Windows directory first. The inventory writes no files, persists no result, modifies no registry setting, uses no network or elevation, and does not disclose certificate bytes, fingerprints, subject/issuer, paths or raw errors in its API. Group labels follow a closed algorithm alias set and report unknown portions as `?`. Library filenames are fixed; only bounded numeric file versions are returned. Personal certificates and external systems are out of scope. A native error, timeout or unavailable provider cannot produce a successful zero-item result. Successful empty source and refusal are distinct states.

Counts describe source occurrences and failed scope checks, not unique assets or risk scores. A certificate listed in multiple scopes is counted once per source; a listed algorithm is not proof of a trusted chain, active use, applicability of a CVE, or migration authorization. Reading an installed DLL's version is not equivalent to observing it loaded. TLS/SSH and application-use detection are not attempted by this tool.

## Qualification

Run `python -m unittest discover -s tests -p test_local_crypto_inventory_ux02.py -v`. The portable suite checks explicit consent, cancellation, platform refusal, confidentiality, successful empty sources, aggregation, failures, timeouts, expected scope and allowlist. The native smoke test is intentionally gated: enable `QRYPTPATH_UX02_EPHEMERAL_WINDOWS=yes` only on an explicitly authorized disposable Windows runner, with packaged collector present and no personal data. The smoke test verifies that native public certificates and allowlisted system components are observed; it does not establish inventory completeness, active usage or trust.

## Ultra-simple UX03: explicit additional local sources

Existing UX02 callers keep their original collection. The UX03 screen shows the expanded scope before asking for consent, then alone sets `extended=True`. Three new progress stages are `applications`, `loaded_libraries` and `configuration`. They perform only read operations; the backend still writes no report, starts no application, contacts no host over a network, and requests no elevated rights.

| Scope | Mechanism | What the result means |
| --- | --- | --- |
| `windows_installed_apps` | QueryInfoKey aggregate subkey counts of the fixed HKLM/HKCU Uninstall paths, using KEY_QUERY_VALUE in the process's existing registry view. It does not enumerate subkeys or open application entries. Cap 16,384 entries per hive. | Registry entry counts, not proven installed software, unique apps, or cryptographic capability. Registry aliases/views are not combined. Permission and missing keys are explicit, with any readable hive count retained. |
| `qryptpath_process_modules` | GetModuleHandleW by each of the seven fixed DLL basenames, within this process only. | Whether that basename was found in this process during the sample. No load, attribution of actual usage, version, path or publisher, other-process inspection, or full host coverage. Missing module is not missing installation. |
| `windows_runtime_configuration` | Read only the exact HKLM FipsAlgorithmPolicy Enabled value; recognize DWORD 1/0. | Configured flag only, not the actual running crypto mode and not a FIPS compliance finding. Missing/invalid is unknown, rather than default disabled. |

The summary combines in-scope observations and source-status checks; counts for failed or unsupported sources are not applications or modules. The process snapshot and system-directory versions must not be combined to infer which version is loaded. No Runtime TLS/SSH, remote host, registry version changes, certificate writes, or identity values are accessed.

Primary references: Microsoft's [Uninstall registry key](https://learn.microsoft.com/en-us/windows/win32/msi/uninstall-registry-key), [RegQueryInfoKeyW](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeyw), [GetModuleHandleW](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandlew), and [Windows guest baseline FIPS registry setting](https://learn.microsoft.com/en-us/azure/governance/policy/samples/guest-configuration-baseline-windows).

On an authorized disposable Windows runner set `QRYPTPATH_UX02_EPHEMERAL_WINDOWS=yes` and `QRYPTPATH_UX03_EPHEMERAL_WINDOWS=yes` to execute both native smoke tests. The portable test suite never reads real registries and covers old consent, source transitions, refusals, aggregation bounds, no registry enumeration, fixed numeric policy values, and cancellation.
