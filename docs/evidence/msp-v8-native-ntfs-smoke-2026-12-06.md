# Native Windows NTFS synthetic recovery smoke — 2026-12-06

Status: PASS, synthetic filesystem scope only.

- Source: 235ebbeab5d89c1aaaae2b8dcb4725e2bf37739b
- Workflow commit: 7c53773e3fcae55ba62399bb7372e7bfed560757
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47629447746
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47629447746/job/146018356676
- All seven recorded steps succeeded.
- Runner OS: Microsoft Windows Server 2025 Datacenter, build 10.0.26100.
- Runner image: windows-2025-vs2026, 20261129.326.1.
- Interpreter: CPython 3.15.2, tags/v3.15.2:5e58eaa, MSC v.1951 64-bit AMD64.
- Scratch filesystem explicitly checked by Get-Volume: NTFS.
- Source checkout verified at the exact target commit.
- Permissions: Contents read and Metadata read.
- Test completion: 2026-12-06T08:44:52Z.

## Extract from retrieved job log

```
NATIVE_SCRATCH_FILESYSTEM=NTFS
test_hardlink (__main__.Tests.test_hardlink) ... ok
test_interrupt_and_restore (__main__.Tests.test_interrupt_and_restore) ... ok
test_unexpected_quarantine (__main__.Tests.test_unexpected_quarantine) ... ok
test_wrong_digest (__main__.Tests.test_wrong_digest) ... ok
Ran 4 tests in 1.785s
OK
```

The interruption test covers 0, 1 and 2 moved package directories, six fresh recovery processes, and verifies 165 synthetic package files and eight synthetic data files per case. The test does not use retained V8/V7 binary archives.

Node 24 setup action completed; its dependency emitted a nonfatal punycode deprecation warning.

## Admission boundaries

This result establishes native Windows NTFS behavior of the R2 recovery logic in isolated synthetic scenarios. It does not establish complete nine-test archive-based qualification, recovery after power failure, ACL isolation, GUI compatibility, actual encrypted database integrity, service interoperability, permanent installation, or redistribution clearance. None of those gates are relaxed. No customer data, no installed product, no SCM service creation.

The prior interoperability workflow remains archived and inactive. Preserve its existing evidence and the exact original archives.
