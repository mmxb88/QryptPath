# R5.2 — Offline interactive MSP scenario explorer

Parent a8ef70e6fd3b1ed456e770e4f2038f3a7e626098, tree 5562881ba6c2dd9764205016d2b37cae29075b8d. Targeted 3/3 in 0.038 s; full regression 233/233 in 18.580 s with QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression log SHA-256 3c8e90aebb18c657fb8049756fc346d06051866e2e75009c3aa54a2a1dc27e08. Generated HTML SHA-256 9a14a2241012c4f9c869023ac2285076720786d4a3859869a7f3e7b7217f7725.

Generate: python -m qryptpath.msp_interactive --log tests/fixtures/r4c-targeted.log --output demo.html

Twenty discrete budget/staff combinations, each computed by the existing engine at generation time. Eight blocked scenarios, twelve feasible scenarios. Native selectors switch pre-rendered panels; CSP pins the sole script hash, no network calls or dynamic HTML injection. Tests validate scenario objectives, initial visibility, unique IDs, pinned script, and historical evidence integrity. Chromium file navigation returned ERR_BLOCKED_BY_ADMINISTRATOR; no end-to-end browser or mobile rendering result established, no attempt to override this restriction. The French demonstration is still fictional, read-only, and not a production or client assessment. Next: bilingual interface, real browser qualification in an authorized environment, and report export.
