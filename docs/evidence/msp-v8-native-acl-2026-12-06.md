# Native Windows NTFS account ACL isolation — 2026-12-06

Verdict: PASS within the disposable synthetic ACL laboratory.

- Source: bcae9ad136f2134abe291a5bd3344bf43115acf4
- Workflow: ac375455cde14e533175f38d94ddc62ecc8e1f11
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47630784048
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47630784048/job/146022611598
- All five recorded steps succeeded.
- Windows Server 2025 Datacenter, build 10.0.26100, image windows-2025-vs2026 20261129.326.1.
- NTFS system volume confirmed. GitHub token Contents read and Metadata read.
- ACL execution began 09:00:34 UTC and completed 09:01:20 UTC.

Retrieved log:

```
NATIVE_ACL_FILESYSTEM=NTFS
ACL_OWNER_OK read=8 write_open=8 create_delete=1 credential_denied=1
ACL_CLIENT_OK private_denied=25 credential_read=1 credential_denied=2
ACL_OUTSIDER_OK private_denied=25 credential_denied=1
ACL_LAB_OK accounts=3 denied=54 data_files_unchanged=9 cleanup=true
```

The test creates three non-administrator local accounts with exact token SID verification. The owner can read and open eight private files for writing and create/delete a probe; client and outsider are denied private read/write/delete/create operations. Client can read its synthetic credential, but cannot modify or delete it; owner and outsider cannot read it. Nine synthetic files retain their original SHA-256 values after every role. The temporary accounts and root are removed and their absence checked.

Scope limitation: this proves the tested ACL layout and actual access-denied behavior, not cryptographic integrity of live SQLCipher stores, production ACL provisioning, resistance to administrators or an already compromised owner account, permanent installation, or frozen V8/V7 interoperation. No service registered; no real credentials or customer data used.

Prior native evidence: NTFS recovery 4/4, run 47629447746; source-based Tk assistant 6/6, run 47630529168. Do not substitute these separate proofs for complete integration acceptance.
