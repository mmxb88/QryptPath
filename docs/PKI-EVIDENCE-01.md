# PKI-EVIDENCE-01

The offline planner can now review a selected Windows PKI metadata snapshot against
an already approved inventory with `PlanningSession.review_pki()`. The review is
read-only, separate from the plan, and is invalidated by clearing or replacing
the analysis. No network call, trust-store access, private keys or certificate
contents are needed. This lot does not wire a new graphical workflow.

Supply raw bytes from the existing `qryptpath-windows-pki-1` format, an explicit UTC
`as_of`, and a mapping containing exactly `tenant`, `inventory_sha256`,
`snapshot_sha256`, and `bindings`. Each binding has `asset`, `sha256` and
`issuer_asset` (null when not declared). The asset must be present, and a declared
issuer must be an existing direct inventory dependency. A different tenant or
either different hash is refused. Hash matching binds input bytes, not authorship
or authenticity. Repeated certificate fingerprints across assets are allowed;
repeated bindings for a single asset are refused.

The report separates key algorithm, certificate signature algorithm, date-window
status, and declared issuer dependency. The dates are evaluated at the specified
instant, not as an identity or trust decision. A missing certificate is unknown,
not removed. A Root-store entry does not prove chain trust. No signature, chain,
technical key usage or revocation is validated, and an undated snapshot has
unknown freshness. The report does not authorize a migration or turn declared
links into proof of certificate issuance.

Use a repository root on the Python module path. Windows PowerShell:

```powershell
$env:PYTHONPATH = "$PWD;$PWD/tests"
py -3.12 -m unittest -v test_pki_evidence_01 test_cert_evidence test_adcs
```

The new tests use only fictional digests and synthetic metadata; existing PKI and
AD CS collectors were not executed against a real store or controller.
