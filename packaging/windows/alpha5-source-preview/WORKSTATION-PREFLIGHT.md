# Alpha 5.15 — workstation preflight candidate

Read-only PowerShell candidate for ordinary Windows x64 machines. No Python, elevation, package extraction, service registration, network request or system modification. It checks an existing local fixed NTFS parent with no reparse-point ancestors, workstation version, native x64 processor architecture, available disk space and an observed VC++ x64 v14 registry entry. The default 1 GiB free-space threshold is a conservative policy estimate, not measured installation capacity. A registry entry does not prove the runtime version is sufficient, DLL loading works or prerequisite installation is complete. It does not test write access, ACL admission, Windows support lifecycle, signing, compatibility with EDR, package integrity or license clearance.

Run only the read-only probe from trusted checked-out source (do not change execution policy to bypass controls):
```powershell
.\workstation_preflight.ps1 -TargetParent 'C:\Users\Public' -RequiredMiB 1024
```
Choose an existing intended parent appropriate to the test environment; this example is not a recommended production install path. It emits JSON without machine name, account, serial number or target path. A successful basic check never authorizes installation. Do not bypass hosted-only provisioning safeguards. Test script contains nine controlled decisions, three unsafe path refusals and a native read-only probe. Candidate tests not yet executed. Alpha 5.14 review is a separate gate.
