# Restricted A10 owner delivery

The installer with 166 payload files and 115 notices passed hosted qualification in [run 48096983176](https://github.com/mmxb88/QryptPath/actions/runs/48096983176). Its exact bytes were not retained. The owner-envelope mechanism passed seven synthetic tests in [run 48097710558](https://github.com/mmxb88/QryptPath/actions/runs/48097710558).

## Owner preparation

On a trusted computer, use an existing Python environment with cryptography installed. Download and inspect [seal_a10_owner_review.py](../../packaging/windows/seal_a10_owner_review.py). Choose an existing private directory with reviewed ACLs outside the repository and open a terminal there. Generate a new encrypted private key and its public counterpart:

```powershell
python .\seal_a10_owner_review.py generate owner-private.pem owner-public.pem
Get-FileHash -Algorithm SHA256 .\owner-public.pem
```

Choose a strong passphrase of at least 16 characters; keep it and the encrypted private key securely backed up. Only share the public PEM and its SHA-256 fingerprint. Never upload the private PEM or passphrase, and never commit them.

After explicit confirmation of the recipient, add the public PEM (exact LF bytes) and lowercase SHA-256 fingerprint as `packaging/windows/a10-owner-recipient/public.pem` and `fingerprint.txt` in the audit branch. The recipient-file push triggers the prepared workflow. A partial or invalid recipient fails closed; no recipient files have been added yet. Do not use the historical R2 key unless ownership and availability are confirmed.

## Exact candidate delivery

The workflow rebuilds once, validates the notice-bearing payload, exercises installation and removal, verifies the extended synthetic diagnostic, and encrypts the exact installer against the new owner key. Only ciphertext and four nonbinary receipts are retained. The sealed artifact is accessible according to GitHub artifact access rules; confidentiality is provided by encryption, not by repository visibility. The workflow is prepared but not yet executed with a real owner key.

Use the ciphertext SHA-256 reported by the trusted workflow log and obtain the receipt from the same run. Verify source, receipt and run before opening:

```powershell
python .\seal_a10_owner_review.py open QryptPath-A10-owner.sealed installer-receipt.json owner-private.pem CIPHERTEXT_SHA256 QryptPath-A10-evaluation.exe
Get-FileHash -Algorithm SHA256 .\QryptPath-A10-evaluation.exe
```

Replace CIPHERTEXT_SHA256 with the exact lowercase digest in the qualification log. The plaintext digest must match installer-receipt.json. The envelope is not a code signature. The installer remains restricted to synthetic evaluation; do not disable security checks or redistribute. Complete independent Windows evaluation, version-specific license review and signature policy before release.

Current blocker: confirmed owner recipient not supplied. No purchase, private-key upload, plaintext publication or production authorization.
