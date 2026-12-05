# R5.46 — Offline encrypted restore candidate

Founder: Maher Daoud-Brikci. MIT for QryptPath code.

Base: 95ec68dc04fcbb2152288d06db4a073a200f5640 (R5.45).
This candidate restores only the final published envelope with its authenticated
receipt, admitted backup key and independently supplied current checkpoint.
It copies authenticated SQLCipher ciphertext into a new private directory under
a purpose-specific reservation. No plaintext database export, overwrite, rekey,
activation, or automatic pending-state clearing. Existing five-key separation
and the prior receipt scope are unchanged. The new file is fsynced, linked
without replacement, checked against the authenticated bytes and acknowledged
only after local transaction success. An interrupted acknowledgement can leave
a valid but inactive copy and a pending reservation; do not use that copy.

Linux trusted exclusive directory and ancestor ownership is a precondition,
not protection against hostile same-UID writers. Storage key stays unchanged.
The existing external service is still a local prototype; its generation
protects the key policy operation, not a permanently non-rollbackable portfolio
checkpoint. R5.47 must address independently protected monotonic state.
No production activation, crash/power-loss guarantee, key custody or service
isolation claim. Public release and MIT license unchanged.

Qualification: ten new targeted cases in tests/sqlcipher_restore_lab.py;
no result claimed until an independent run is inspected. Local environment
cannot fetch GitHub via DNS and has no sqlcipher3 driver.
