# PQC-MIGRATION-01: compare two assumptions

Use the existing approved offline analysis session, then call:

```python
options = {"as_of": "2026-12-13T07:01:00Z", "authorized": True}
result = session.compare_pqc_migration(baseline, candidate, **options)
raw_json = session.export_pqc_migration_comparison(baseline, candidate, **options)
```

Both assumption sets use the existing PQC-MIGRATION-01 schema and must match the
current tenant and inventory SHA-256. Supply TLS, SSH, PKI or AD CS input using the
same options as the original planner. Scope and consent are validated before
evidence is reviewed. The function reads each evidence family once for both
scenarios, then builds two sets of advisory waves against the same evidence.
Each call, including export, rechecks supplied evidence and the session's lab
freshness. Do not expect byte equality across evidence expiry or session changes.

The output lists changed assets only, including changed priority within a wave,
direct and inherited deadlines, reported compatibility and planning holds. Numeric
deltas are candidate minus baseline. A cost delta requires amounts in the same
declared currency: no exchange rates, totals, budgets or savings are inferred.
Missing values are null, never zero. A negative effective-deadline delta means a
tighter deadline, not proof that the schedule can meet it. Dependency precedence
is unchanged. Residual risks apply even to rows that qualify for lab evaluation.

The JSON export returns canonical bytes; it does not write or upload anything.
Treat tenant, asset identifiers and financial estimates as sensitive. Evidence
digests bind the included summary, not publisher identity or production status.
No scanner, Desktop UI, rollout, migration authorization, or proof of
compatibility is added.

## Desktop

After authorizing and analyzing a local inventory in the Planner, open
**Scenarios PQC**, click **Comparer / Compare**, approve the local read and select
the baseline and candidate assumptions files. The dialog uses the active
organization and exact inventory hash, shows the changed assets, dependency
order, and residual risks. It uses only current in-session local lab evidence,
if present; this dialog does not import separate TLS, SSH, PKI or AD CS evidence
files. Use the core Python API for those inputs.

**Exporter JSON / Export JSON** is separately consented and saves the displayed
snapshot, offline, in plaintext. Use a private destination on a filesystem
supporting hard links; an existing destination is never overwritten. Re-analysis,
organization change, clearing or locking closes the dialog and invalidates export.
The interface does not compare signed AD CS artifacts, assess production readiness
or authorize changes.
