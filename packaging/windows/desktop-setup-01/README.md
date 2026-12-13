# DESKTOP-SETUP-02 — QryptPath Windows x64 private lab

The existing lab installer path is retained for continuity. This revision installs the **offline Tk planner**, not the WinForms commercial Desktop, a production MSI or a Keycloak/Stripe integration. The only writable locations are the explicitly named disposable lab and its synthetic fixtures; no certificate, existing scheduled task, system Python or R4/R5 state is modified.

## Exact inputs

- Application A: `d21112241219578bec171a4bac359cec43e2a734`; B: `1e76d9685ce58a7bb761f3155f7c6bbd7cfcd9c3`.
- [Official complete CPython 3.14.11 Windows x64 ZIP](https://www.python.org/ftp/python/3.14.11/python-3.14.11-amd64.zip); [PSF manifest](https://www.python.org/ftp/python/3.14.11/windows-3.14.11.json), pinned SHA-256 `3cc72b5a42e613a1927f9fcf8c595760164fb488ec86db37bda4d6c6f0e75d6e`. This is **not** the embeddable ZIP without Tk.
- Tcl/Tk 9.0.5 ships in the same pinned archive, including the script library in the 9.x DLLs. Do not substitute host Tcl/Tk. The launcher strips Python and Tcl path overrides; `-I -B` and `python314._pth` restrict import paths.
- Crypto 51.0.1, cffi 2.1.1 and pycparser 3.12 are reused from the 165 SHA-verified existing lab vendor files; no environment installs. The preserved `LICENSE.txt` in the official CPython ZIP includes PSF and Tcl/Tk notices. The vendor wheels retain the archived declared license notices. See `NOTICES-PROVENANCE.md`.

The exact installed B slot passed 116 historical checks and 16 additional Windows AD CS/PQC checks. It includes six pinned Windows collector scripts from the application tree, with original bytes preserved. Published Desktop comparison and graph changes after B are not part of that installer. No clean Windows VM, publisher signature or redistribution approval is claimed.

## Lifecycle

The opened Desktop process itself holds an exclusive Windows byte lock for its lifetime. Maintenance and launch acquisition fail closed rather than waiting or terminating an existing user application. After acquiring that lock the Desktop rechecks the current activation receipt and its executable slot before creating its window. Maintenance operations hold both installer and Desktop locks; native locking is a cooperating-process boundary, not protection against an administrator or an uncooperative program executing a slot directly.

The activation receipt is flushed then atomically replaced. At a pre-commit failure the old activation remains authoritative and a verified staged slot can be reused. At a post-replace failure without an ACK, a new process must inspect activation before any retry; rollback to the previous authenticated slot remains available. This does not prove physical power loss durability, arbitrary interruption outside the measured boundaries, or multi-user installation. Existing synthetic DPAPI data are independent of payload slots.

```powershell
py -3.12 -B packaging/windows/desktop-setup-01/stage.py '<official exact CPython ZIP>' '<existing R4 lab source>' '<fresh A or B stage>' '<commit A or B>'
py -3.12 -B packaging/windows/desktop-setup-01/build.py '<verified stage>' '<fresh private output>'
py -3.12 -B packaging/windows/desktop-setup-01/native_lifecycle.py '<Setup A>' '<Setup B>' '<stage A>' '<stage B>'
```

Control tooling uses host Python only during construction/testing, not at install or Desktop launch. Setup and binaries remain private and unsigned; no redistribution approval, signing, public artifact or publication.
