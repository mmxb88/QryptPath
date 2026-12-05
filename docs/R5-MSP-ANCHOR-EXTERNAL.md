# R5.22 — External trust-root contract

Parent 383487929666de0708bc23354adc29910b54a6e7. Founder: Maher Daoud-Brikci. MIT.

Local targeted tests: 7/7 in 0.161 s. Full local regression: 369 tests in 32.242 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Log SHA-256: 30aef6ee259bbc888d66320e543d3b54a76f5fa50860c352352ffe51430f5ca5.

Opt-in interface to an independently provisioned durable linearizable external service. An atomic claim marks the external reference pending before local mutation; finish acknowledges the new MAC only after local commit. Pending or mismatching references block access. The fixture is in-memory only; no remote service or actual crash-durable external backend is implemented. Tests cover cancellation-history rollback, two concurrent copies, pending claims, failed finish, errors after claim, ordinary change and read-only status.

Trust limitations: external service must authenticate clients, bind each reference to a separately provisioned identity, persist claims, prevent rollback and reject stale claims. Older local APIs must remain inaccessible. An error after claim can permanently block progress; no automatic recovery, timeout release, or authenticated recovery protocol is provided. If finish committed but acknowledgement was lost, reinspection may show the exact successor; no operation should be replayed automatically. Same-state copies are not uniquely identified. No production admission, network service, independent audit, or full power-loss qualification. Alpha 12 unchanged. No hosted CI run for this candidate.
