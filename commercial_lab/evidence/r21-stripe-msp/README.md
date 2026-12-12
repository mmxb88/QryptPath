# R21 laboratory evidence (sanitized)

The runner replaces the original account, CLI path, configuration path and project
selector with environment settings. It needs a dedicated, explicitly authorized
Test-only Stripe profile; never provide a live profile or a shared test account.
Use a private temporary directory (0700) and never upload its sqlite inbox or
fixture journal. The runner performs Test-only mutations on tagged fixtures and
cleans them up. Do not run it against production.

The native proof was not rerun for publication. The original runner digest is
recorded separately; the redacted derivative has its own SHA-256 in the manifest.
This dossier is not a production installation or commercial activation.
