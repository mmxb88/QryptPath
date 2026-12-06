# Native Windows assistant smoke qualification — 2026-12-06

Verdict: PASS for native source-based Tk assistant and temporary I/O smoke only.

- Tested source: aff7b93281b0689c9cf4f7302bcb5c9c245f927e
- Workflow: 051089dac9e294c8fb2a3bfb1218f36f9ea3d4fc
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47630529168
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47630529168/job/146021799680
- All seven recorded steps completed successfully.
- Windows Server 2025 Datacenter 10.0.26100, runner image windows-2025-vs2026 20261129.326.1.
- CPython 3.15.2 AMD64, build 5e58eaa, MSC v.1951.
- Native NTFS scratch confirmed.
- GitHub token: Contents read and Metadata read.

Retrieved job log extract:

```
NATIVE_SCRATCH_FILESYSTEM=NTFS
test_cancel_scratch (__main__.Tests.test_cancel_scratch) ... ok
test_native_window (__main__.Tests.test_native_window) ... ok
test_real_environment (__main__.Tests.test_real_environment) ... ok
test_real_scratch_io (__main__.Tests.test_real_scratch_io) ... ok
test_scratch_denial (__main__.Tests.test_scratch_denial) ... ok
test_wrong_archives_refused (__main__.Tests.test_wrong_archives_refused) ... ok
Ran 6 tests in 1.594s
OK
```

Actual native Tk window mapped, actual temporary create/write/read/delete and cleanup, real platform and disk observation, invalid dummy archives refused. Confirmation prompts and permission-denied exceptions were mocked in targeted tests. No original valid archive extraction or frozen assistant executable was exercised.

Together with the separate 4/4 NTFS recovery smoke (run 47629447746), this establishes ten passed tests across two native Windows smoke runs. This is not a full Windows acceptance suite. ACL isolation, real denied access between accounts, original V8/V7 integration, production install/uninstall, crash durability across power loss, and redistribution remain unqualified. The old interop workflow remains inactive. No new workflow requested by this evidence commit.
