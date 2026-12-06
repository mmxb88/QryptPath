# Alpha 18 — R10 independent checkpoint laboratory scope

Maher Daoud-Brikci — MIT. Experimental, synthetic data only.
This document records targeted evidence, not a completed global qualification.

- R10.5a: [83/83](https://github.com/mmxb88/QryptPath/actions/runs/47594272151), including 57 independent freshness cases, 14 retained NV recovery cases and 12 anchored-reader cases.
- R10.5b: [95/95](https://github.com/mmxb88/QryptPath/actions/runs/47594487180), adds 12 coordinated checkpoint recovery cases.
- R10.5c: [30/30](https://github.com/mmxb88/QryptPath/actions/runs/47594911939), 22 retained encrypted integration cases and eight new same-UID single-scope SQLCipher portfolio cases. The [first campaign](https://github.com/mmxb88/QryptPath/actions/runs/47594693511) failed eight setup cases because a binary client key was incorrectly supplied to scope derivation. The fixture was corrected to use the existing normalized root fingerprint; assertions and engine unchanged.
- Global campaign [47595726144](https://github.com/mmxb88/QryptPath/actions/runs/47595726144) targets b245f80945a6de94169a22acabb125f4734b534c. 1698 scheduled executions, including 14 historical expected skips. A separate completed evidence record is required before publication.

## Threat model and boundaries

The R10 profile is separate from the historical application engine. Its bounded history supports at most 256 receipts per identity including genesis. Exact identity, sequence and digest must agree. R10.2 Ed25519 is a classical comparison profile; R10.3 uses real ML-DSA-65 via trusted OpenSSL CLI, pinned public key, unique random challenge, one attempt, bounded local monotonic window and no classical fallback. A signature proves key possession, not independently trustworthy state freshness.

The independent SQLite authority is a trusted-host laboratory component. Its entire history must agree with validated native simulator NV history. Coordinated writes are serialized by a dedicated lock; authenticated durable outer and inner intents bind exact transitions. Explicit recovery requires an independently retained predecessor and must not extend NV. All access must use the wrapper; trusted exclusive writers, private directories, independent keys and protected configuration required. No automatic retry or repair.

R10.5c uses a same-process, same-UID experimental single-scope adapter; it does not establish an independent security boundary. The private signing key is available to the trusted laboratory adapter. The new profile does not yet combine its coordinated state mechanism with the separate-UID strict hybrid TLS transport from Alpha 17. A pre-extension recovery may restore normal admission; a committed authority advance with an old application root remains fail closed. Interrupted application CAS or SQLCipher mutations are not automatically reconciled.

Complete rollback of simulator, local and authority state remains outside the demonstrated protection. No physical TPM, actual power loss, measured boot or trusted manufacturer provenance, malicious privileged host resistance, production admission, independent audit or certification. Windows and macOS portable tests are not native PQ/SQLCipher/TPM qualification. No DOI claimed.
