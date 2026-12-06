# Alpha 4.2 native DPAPI journal protection — 2026-12-06

PASS for hosted Windows NTFS current-user DPAPI and synthetic journal recovery.
- Source: 454dc9be3adba0db314a87b53e62f3951fb7edee
- Workflow: d0601fd0e2cdfe1473b47420b34cc318c649dfe4
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47692016573
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47692016573/job/146216426357
- All five recorded steps succeeded.
- CPython 3.12.10 AMD64.

Verified log markers:

```
Ran 25 tests in 1.959s
OK
DPAPI_JOURNAL_NATIVE_ACCEPTED tests=25 filesystem=NTFS synthetic=true cleanup=true installation_authorized=false
DPAPI_OTHER_USER_REFUSED sid_verified=true ciphertext_read=true own_dpapi=true
DPAPI_CROSS_ACCOUNT_ACCEPTED cleanup=true
```

The native CryptProtectData/CryptUnprotectData current-user codec protected a randomly generated 32-byte key with transaction-bound optional entropy. Six DPAPI scenarios passed, including wrong context, corrupted envelope, plaintext downgrade refusal and subprocess interruption with repeat recovery. A separate non-administrative local account with a loaded profile could read the DPAPI ciphertext, successfully use its own DPAPI context, but could not decrypt the owner's fixture. No key material was logged. The raw laboratory key format remains explicitly selectable for previous experiments, with no automatic fallback. DPAPI protection has not yet been exercised by the actual SCM recovery adapter. This does not establish anti-replay, resistance to privileged administrators, recovery after loss of the owner's profile, power-loss durability or PQ assurance of DPAPI. No actual customer data, production installation or commercial distribution.

Next gate: select the DPAPI format explicitly in the SCM registration recovery adapter, repeat the native process-interruption proof, and preserve previous raw-lab evidence separately. Actual SQLCipher startup recovery remains a separate gate.
