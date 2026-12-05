# R5.44 — Encrypted portfolio backup preparation

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Parent 3f271788ea31427f6f819e4f96b1d5a0d069f231. R5.43 benchmark completed (run 47542730029): median CPU 88.655/149.603 ms, wall 110.170/182.020 ms, peak RSS 30404/36512 KiB, file 73728/73728 bytes, plain/encrypted respectively. No integrity checks removed.

This opt-in module reads a bounded, private, standalone encrypted snapshot from a quiescent source, validates its exact independent checkpoint and SQLCipher page integrity on an encrypted temporary copy, and wraps the original ciphertext in AES-256-GCM. Context and checkpoint are bound to a distinct AEAD domain; three distinct 32-byte keys required. Prepare authenticates the outer envelope and validates the inner ciphertext, returning encrypted bytes only. Eight proposed tests. No plaintext SQLite export, automatic publication, live restore or runtime authorization.

Limits: offline snapshot source and trusted paths required; sidecar and stat checks do not establish quiescence. Untrusted input could contain arbitrary bytes; no claim that merely checking a header proves encryption. SQLCipher validation uses a private temporary directory, not secure erasure or memory protection. Separate key custody and nonce budget remain caller responsibilities. Existing backup intent, publication, and key registry APIs are not yet wired to this new envelope domain; do not use this low-level preparation interface to bypass those controls. No production deployment or automatic cutover. Qualification pending.
