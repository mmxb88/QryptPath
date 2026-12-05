# Alpha 14 — Portable research core qualification (R7.1)

Founder: Maher Daoud-Brikci. MIT. 2026-12-05.

Source: exact released commit 2176907329a62391a3e10be2e1048cfda592f328.
Workflow: 61b08da069cefeb23d47e4c273b5596dcc066cac.
[Independent three-platform run](https://github.com/mmxb88/QryptPath/actions/runs/47558462449).

| Platform | Architecture | CPython | SQLite | Passed | Seconds |
|---|---|---|---|---|---|
| Ubuntu 24.04 | x86_64 | 3.12.16 | 3.45.1 | 227/227 | 15.692628 |
| Windows Server 2025 build 26100 | AMD64 | 3.12.10 | 3.49.1 | 227/227 | 23.797 |
| macOS 26.7.2 | ARM64 | 3.12.10 | 3.49.1 | 227/227 | 12.420291 |

All three jobs passed without failures, errors or skips. The 37-module,
227-case inventory matched on all three platforms (SHA-256 of sorted test
IDs separated by newline: 22f6d37a75ea7ec3df52fb95cc6c81eca3257786198d383d2724ea85d1186599).
The historical R4 log fixture SHA-256 was checked on each platform. No
optional dependencies or functional code changes. The 681 executions
represent 227 distinct existing tests on three OS/architecture profiles,
not 681 additional distinct cases.

Scope: research planning, graph and scheduling algorithms, inventory
and evidence parsing (including synthetic Windows certificate store data),
historical evidence admission, canonical encoding and offline HTML demos.
This is not a native Windows certificate collector test, Windows desktop
or Intel macOS qualification, nor a qualification of SQLCipher, UID/ACL
isolation, authenticated authority persistence, PQC toolchains, or
production security on these operating systems. All sources remain
experimental. No customer data or production activation.
