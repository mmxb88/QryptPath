# Alpha 14 — Supplemental PDF qualification

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Exact released source: 2176907329a62391a3e10be2e1048cfda592f328.
[Independent PDF qualification](https://github.com/mmxb88/QryptPath/actions/runs/47558137330),
workflow commit bf868b218d979c1619d3a69f79c31e8bc8423b51, job 145792975640.
Ubuntu 24.04, Python 3.12, ReportLab 4.4.9, pypdf 5.9.0.

The workflow checked out the exact release commit, installed optional
PDF dependencies in a temporary virtual environment, and ran the existing
test_msp_pdf and test_msp_attribution modules unchanged.
7/7 passed in 0.454080443 seconds, zero failures, errors or skips.
Five cases are the previously skipped PDF cases in R6.7; two attribution
controls duplicate already passed cases.

An additional matrix exercised both languages, five fictional budgets
(80, 99, 100, 120, 200), and four staffing levels (1–4).
40/40 one-page A4 PDFs, 40/40 deterministic repeated outputs,
40/40 author and MIT text checks, 16/16 infeasible cases blocked,
24/24 remaining cases without the blocked-schedule notice.
All outputs contained the historic X25519MLKEM768/ECDSA-P256 evidence
labels and an explicit no-migration-authorization notice. No annotations,
encryption or external/customer data. The workflow logs contain
individual SHA-256 digests and file sizes. This is structural/text
validation, not visual rendering, accessibility or production assurance.
The report footer retains the historic R5.4 lab label.

## Cumulative inventory coverage

- [Global R6.7](https://github.com/mmxb88/QryptPath/actions/runs/47557101287),
  exact functional parent 465187bbfac0529538de7ab7bd0bf778134a2286:
  631 passed of 645 discovered, 14 skipped.
- [Supplemental local PQC](ALPHA14-PQC-LOCAL-VALIDATION.md):
  13 passed including 9 previously skipped cases, exact released blobs.
- Supplemental PDF: 7 passed including the remaining 5 previously skipped.

645/645 distinct cases in the original R6.7 inventory have positive
evidence across these three campaigns (631+9+5), not one combined test run.
The 14 historical skips remain part of the original global run's record.
The exact release changes only version metadata and documentation relative
to the qualified parent. No claim of independent PQC authentication across
libraries, hardware-backed permanence, production security, or Windows/macOS
is made. The five PDF tests did not require any functional source changes.
