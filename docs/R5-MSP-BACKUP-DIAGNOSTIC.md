# R5.34 — Read-only backup registry diagnostic

Founder: Maher Daoud-Brikci. MIT.

Parent b9099fb0a0e0431f3b81f96fdbf3788acb8bf783. Backup suite: 64/64 in 3.903 s, log SHA-256 33ef61cfb0ee6ca1d66ad117edf84a0981761e48e72ed250049da39780a16a9e. Command: PYTHONPATH=tests:. PYTHONDONTWRITEBYTECODE=1 python -m unittest test_msp_backup_diagnostic test_msp_backup_registry test_msp_backup_keys test_msp_backup_intent test_msp_backup_recover test_msp_backup_publish test_msp_backup_workflow test_msp_backup_crypto -v.

Read-only SQLite snapshot inspection validates schema, canonical policy and reference. Two external reads must agree. Four observations distinguish ready matching, ready mismatching, pending matching and pending mismatching references. No recovery or runtime authorization, no claim/finish call. Tests verify unchanged database bytes for four observations, invalid schema, changing or malformed external reference and missing file. The existing registry still denies pending state.

Limits: matching references do not prove absence of backup side effects, and different references do not prove a legitimate successor. External read may acquire a write lock internally. This is not a linearizable two-store snapshot or proof of filesystem durability. Trusted paths and trusted external service required; use under operator quiescence. No automatic clearing, no reconstruction of lost tickets, no recovery from simultaneous rollback. Prospective authenticated transition intent and a separately protected recovery protocol are needed for safe recovery. No hosted CI, full project regression, production qualification or live database encryption claimed. Alpha 12 unchanged.
