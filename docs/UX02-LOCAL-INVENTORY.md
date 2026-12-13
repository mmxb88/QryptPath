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
