# R5.17 — External keyring reference

Founder: Maher Daoud-Brikci. MIT.

Parent 8b1cc402a74f64eacc04e4ff1a52366c240bf90f. Local targeted tests: 8/8 in 0.219 s. Full local regression: 331 tests in 26.153 s, OK. Command: QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression log SHA-256 9b7631e10f7493cad0ee9bbb133aed0c8b7fea32166533f4b4adaa225a7e6194.

Read-only inspection validates the sealed keyring and produces an exact reference binding the epoch, portfolio checkpoint and authenticated registry MAC. Guarded change/apply compare against the independently trusted expected reference inside the existing write transaction, returning the successor reference only after successful commit. Tests cover a restored revoked key, valid rollback within the same epoch, divergent same-epoch states, stale references, invalid reference/key, failed change and 32 concurrent updates with one accepted.

This is an opt-in guard, not an external reference service. The expected reference must be independently protected against modification and rollback. The caller must durably publish the successor reference; the two stores are not atomic, and a crash or loss of the successor may block access. Older APIs can bypass the guard and must be inaccessible to untrusted callers. Same-reference clones are not distinguished. Exclusive trusted path, separate high-entropy keys and trusted clock remain required. No runtime admission, production qualification or independent audit. Alpha 12 release unchanged.
