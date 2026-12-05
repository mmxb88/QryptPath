# R5.36 — Process-exit boundary verification

Founder: Maher Daoud-Brikci. MIT.

Parent 6e51c2552a5ee615224c7e43ece1e3213f077774. No runtime source changes. Local backup regression: 76/76 in 7.711 s, log SHA-256 cf87d0ca1c62aa7baa22dc3a1aa496c125dd0d0a75b1bac867c7a14c6201e39f.

Command: PYTHONPATH=tests:. PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -p 'test_msp_backup_*.py' -v

Four new isolated subprocess cases exercise actual os._exit without normal connection cleanup on disposable synthetic stores. Exit 86 after external reservation and exit 89 after the local SQL update but before its commit both leave the old reference and pending intent; reopening and recovery are denied. Exit 87 after local revocation commit before external completion permits only explicit exact-successor recovery; replay is denied and the revoked policy survives reopening. Exit 88 after external completion leaves the committed rotation available without further recovery. All child inputs are synthetic and transmitted by stdin.

Limits: deterministic test hooks, not arbitrary scheduler or kernel crash injection, physical power loss, or storage-device durability certification. Local and external stores still share a laboratory failure domain. Backup staging and finishing remain disabled in TransitionRegistry. Pending reservations without a committed successor still block; no cancellation is introduced. Earlier safeguards and experimental release status remain unchanged. No full regression claim based on this targeted run.
