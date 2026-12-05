# R5.24 — Authenticated private IPC prototype

Founder: Maher Daoud-Brikci. MIT.

Parent 47038df55545b7f20ba47913fe105094e0466b71. R5.23 full local regression re-run: 377 tests, 30.925 s, OK; log SHA-256 a8f5f9c070f41b3e3c8a557e5845ed6081ba8ea3928a8ced0e6426aef4c6dfdf. R5.24 targeted suite: 16 tests (8 existing persistent external store and 8 new channel tests), 11.036 s, OK. Command: PYTHONPATH=tests:. PYTHONDONTWRITEBYTECODE=1 python -m unittest test_msp_external_channel test_msp_external_store -v. Log SHA-256 9f6f2afe44b30b06bed31e24ebec25c0f56cb5aeb8f92c0ddfe50064645e9a70.

Private binary streams, bounded 4096-byte JSON frames, HMAC-SHA-256 binding fresh pre-provisioned session identifier, message direction, sequence and body. Only read, claim and finish are exposed. A test subprocess owns the service object; the channel client retains only its communication key. Tests exercise wrong key, old sequence, old session, forged reply, oversize frame, disallowed command, service termination after claim and end-to-end guarded key rotation.

Limits: trusted provisioning must ensure fresh session identifiers and independently generated keys. The fixture provisions service secrets via an inherited pipe, and its parent has access to all test secrets and database files. No OS-enforced identity separation, production launcher, network transport, confidentiality, bounded I/O deadline, independent hardware trust, or recovery of ambiguous claims. No production certification. No automatic retries. Full R5.24 regression not yet qualified. Alpha 12 unchanged.
