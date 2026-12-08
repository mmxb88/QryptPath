# QryptPath — standalone offline planner

Candidate source profile. This is not the previously published Windows pilot or the encrypted MSP service. No production security certification or new executable release is asserted.

## Start

In a fresh clone, inspect the candidate branch `product/offline-planner-r1` and use Python 3.10+ with Tk installed:

```sh
python -B -m qryptpath.offline_planner
```

Windows: use an authorized Python installation with Tcl/Tk. Linux: Tk must be installed through your distribution. No third-party Python dependencies are required for this profile. Platform qualification must be checked separately; a source command is not proof of installation on every workstation.

## Working with an authorized inventory

1. Create the fictional CSV template from the window, or select your own authorized CSV/JSON inventory. Do not store keys, credentials, certificate private material or secrets in the inventory.
2. For CSV, enter a short pseudonymous tenant identifier, e.g. `team-a`. JSON already contains the tenant.
3. Enter hypothetical quantum-capability horizons in months, between 1 and 1200, lower then upper. These are assumptions, not forecasts.
4. Confirm that you are authorized to process this inventory in your current environment. Analyze.
5. Review the classification, priority, dependencies, earliest finish and scenario margin for each asset. A missing or unrecognized algorithm is not treated as safe. A declared PQC algorithm does not prove secure implementation.
6. Export to a new HTML or JSON file only if explicitly authorized. HTML is available in French and English. The output is plaintext; use a private approved directory on a filesystem supporting hardlinks. Existing files are not overwritten.
7. Changing the selected input or any analysis setting clears the old result. Use **Effacer la session** before starting another inventory. This clears the application state, not OS memory securely; existing exported files are not deleted.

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

This profile reads an explicitly selected file and performs deterministic local analysis. It makes no network requests and installs no service. OS file access may nevertheless involve mapped or remote filesystems; use an approved local directory. No automatic inventory collection, remediation, data encryption, credential storage, customer authentication or multi-user isolation is supplied. No automatic application persistence. Reports disclose the inventory and are not signed. The user remains responsible for access controls and handling of real confidential data. This is a planning aid, not a production security or compliance decision.

The synthetic-only safeguards of the separate advanced encrypted suite remain unchanged. The source candidate is not a signed, independently installed or newly released Windows binary.
