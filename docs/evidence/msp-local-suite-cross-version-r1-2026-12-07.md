# Local suite cross-version recovery — verified result, 2026-12-07

PASS [run 47909527743](https://github.com/mmxb88/QryptPath/actions/runs/47909527743), job 146942903310, source c962455e377a083fd9d760e7204350627eaa97f8. Actual logs:

```
CROSS_VERSION_RUNTIME 46.0.4 OpenSSL 3.5.5 27 Jan 2026
CROSS_VERSION_RUNTIME 51.0.1 OpenSSL 4.1.1 1 Dec 2026
CROSS_VERSION_UPGRADE_OK revisions=2
CROSS_VERSION_RUNTIME 46.0.4 OpenSSL 3.5.5 27 Jan 2026
CROSS_VERSION_DOWNGRADE_OK revisions=3 original_preserved=true
CROSS_VERSION_RECOVERY_OK old_to_new=true new_to_old=true revisions=3 synthetic_only=true service_started=false
```

This confirms both directions for the synthetic portfolio and exact pinned versions, not an arbitrary format or future version guarantee. No service or real customer data.

Security refresh artifact 16098233526 was independently downloaded and hashed: SHA-256 921370dfa409bb62033383e44db99b19890a902645da9a0c4627bd0123ab92f2. The exact report and all 48 notice files were opened and their reported sizes and SHA-256 hashes verified. 26 of 27 native files have exact reference matches; only the generated EXE is unmatched. The retained distribution includes two upstream CycloneDX SBOM files in cryptography-51.0.1.dist-info/sboms/. PyPI publishes an attestation for the exact Windows wheel, with publishing source commit 7004813b5d1f573103c5357128c6443fbf49e861 and SHA-256 4cff43c6fde29acf0466adca952a9be5832e08fc4486d2e2bc500578b15c4854 (https://pypi.org/project/cryptography/51.0.1/). PyPI attestation was observed, not independently cryptographically verified.

The next narrow acquisition-only workflow collects the two original upstream SBOMs from that locked wheel for license coverage review; no build, no installation, no binaries uploaded. The direct download from the assistant session failed. Independent qualification instructions now point to the refreshed source, still not executed on a physical workstation. No production approval or redistribution clearance.
