# Standalone setup alpha 1 — native Windows qualification, 2026-12-06

Verdict: PASS for standalone experimental preparation assistant, not permanent installer.

- Source: 5fc7408b5f279a5feeed57ac92bf2e8e7df3941d
- Workflow: f88aafe42a11b531143bb1f8d027725074a11eee
- Run: https://github.com/mmxb88/QryptPath/actions/runs/47680657350
- Job: https://github.com/mmxb88/QryptPath/actions/runs/47680657350/job/146180676403
- All nine recorded steps succeeded.
- CPython 3.15.2 x64, native NTFS scratch checked, PyInstaller 6.22.3 onefile console build.

## Verified log evidence

```
Ran 6 tests in 1.515s
OK
FROZEN_SETUP_IDENTITY_DIAGNOSTIC_OK
Ran 6 tests in 0.679s
OK
FROZEN_SETUP_OK tests=6 native_tk=true installation_authorized=false
FROZEN_SETUP_REFUSALS_OK
```

Both invalid ZIP preflight and unsupported --install command returned exit 2. Six source tests and the same six frozen tests passed. The source and frozen counts are separate executions of the same scenarios, not twelve distinct tests.

## Exact output manifest

| File | Bytes | SHA-256 |
|---|---:|---|
| QryptPath-MSP-Setup.exe | 15000367 | b3c05d1b9328518cf5a07dc9eb4e8f55967ffafbdc1ebbb83e9b0ec0db2efcff |
| LICENSE | 1096 | ffe16e9bf529fa66adc06c6969c78c1d6b687e5437185fd381a6972c18fe2be0 |

The binary was built and executed on the runner but not retained as a downloadable artifact. No original valid ZIP staging, permanent installation, production ACL provisioning, service registration or real uninstall was exercised by this setup executable. Its archive admission is still pinned to original V8/V7 ZIPs, not the newer rebuilt pair qualified in run 47632882112. Do not substitute one for the other. Redistribution and signing remain unqualified. No public release.

Next engineering gate: introduce a separate, explicit package identity contract for the integrated candidate, preserve original archive gates, and qualify actual installation lifecycle in a disposable Windows host before production admission.
