# Static package review — 2026-12-06

Original archives 15976021156 (client) and 15975275209 (server), locally rechecked without executing Windows code. Archive SHA-256 values and complete content digests match the earlier evidence. Client 72/72 declared manifest files match; both ZIP CRC checks pass.

Parsed DOS and PE signatures and COFF Machine fields for each .exe, .dll and .pyd member. Client: 70/70 AMD64 (0x8664); server: 62/62 AMD64. No other machine types observed.

Client contains python315.dll, _ssl.pyd and no SQLCipher-named members. Server contains python314.dll and sqlcipher3/_sqlite3.cp314-win_amd64.pyd. Both packages contain identical libcrypto-3.dll (SHA256 75495fe0e079ab00d49be740d3c710a0b94e3f74f9648cb7cc9f768fc7f52319) and libssl-3.dll (SHA256 8957182a9c385bfd9f3f790921de2ddc614cf91f99edbed4e9e5446a46504e32). Static findings are not execution or authenticity qualification.

Distribution gap: the V8 client ZIP contains no license/notice-named files; the V7 server contains LICENSE and runtime-notices. Before any client distribution candidate, include the project MIT license and authenticated notices applicable to the exact Python 3.15.2 client components, including embedded native libraries. Do not blindly copy server runtime notices or assume identical Python versions. Preserve original archive bytes and qualify any new distribution package separately.

SCM: existing tests/windows_scm_discovery_lab.ps1 explicitly requires GITHUB_ACTIONS=true and RUNNER_ENVIRONMENT=github-hosted; it provisions disposable Windows accounts, service rights and private ACLs. Do not spoof these environment variables or run it on a user's ordinary PC. Retain the original criteria (3 cycles, 59 operations, 118 audit events, 12 denied, zero unresolved, data preserved, service removed). A separately reviewed disposable Windows VM protocol would be needed if hosted runner access cannot be restored. No such VM execution occurred here. No deployment or production data.
