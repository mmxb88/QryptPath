# QryptPath — first MSP assessment, review candidate

Use a separate checkout of the review branch. This guide is for **offline single-operator evaluation**, not a commercial service or signed release. The supplied inventory is fictional. Do not enter credentials, customer data, or private keys.

1. From the source root, use a test Python environment with Tk and run `python -m qryptpath.offline_planner`. This exercises the source application, not a distributed installer.
2. Select `examples/release-candidate-01/msp-fictional.csv` and the `demo-only` scope. Set the 60- and 180-month scenario horizons, confirm scope, and analyze. These are assumptions, not a forecast.
3. Review the authority-to-gateway dependency, the unknown algorithm, and the difference between inventory and verified observation. Prioritize evidence gaps. An advertised algorithm does not authorize migration.
4. Confirm plaintext export to a new private HTML file. Open it offline. The report should contain five assets; do not publish it. The report can also be exported in French.
5. Only use the lab certificates and local loopback mentioned in the technical documentation for separate PKI or TLS demonstrations. A CBOM annex requires its own flow and consent. No negotiated group, trusted chain or revocation outcome is inferred from a fictional inventory.

Check whether the dependencies, unknowns and next verification step are clear. A successful fictional assessment does not qualify multi-organization server entitlements, Stripe or deployment.

## Distribution gates

The Windows x64 setup must be qualified with its bundled Python, Tk and cryptographic dependencies. Any distribution must inventory each component and supply the applicable notices. Distinguish SHA-256 file integrity, Git source traceability and Authenticode publisher signature. This source package contains no runtime, installer or signature attestation. Unqualified items stay out of distribution. See [French guide](README.fr.md) and [qualification status](QUALIFICATION.md).
