# SSH Desktop evidence (offline)

Analyze an authorized inventory, then select **Preuves SSH hors ligne** on Windows.
Choose exactly one existing inventory asset and one ordinary JSON file on fixed local
storage. The file is an array of 1–256 SSH-EVIDENCE-01 records (1 MiB max).
Confirm one read. The current UTC clock rejects future claims and every record older
than 24 hours. Account, asset, context and source method are checked; links are not
inferred from names. For each context the UI separates the evaluated KEX claim from
the individual capability, configuration and negotiation sources. Missing, unknown,
or contradictory material is not upgraded to a verified negotiation.

The optional standalone CycloneDX 1.6 export is plaintext; it requires separate
confirmation and a new private JSON destination. It contains the existing SSH report
metadata, the input file/inventory digests, existing per-record provenance, and no raw
extract. It is not a merged hardware/software CBOM or an authenticated handshake.
It may be exported for 5 minutes, only while still fresh and valid for the same
inventory. Closing, changing scope or re-analysis discards the in-memory review.
Changing the chosen path or asset resets consent and the displayed review.

No SSH client is executed. No network, remote credentials, host authentication,
live SSH collection or service qualification is involved. Native Windows qualification
uses synthetic claims; only the Desktop import/review/export path is real.
