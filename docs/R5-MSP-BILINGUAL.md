# R5.3 — Bilingual MSP demonstration and JSON reports

Parent 8956cbf39ce7bfb7825db0110e27680215373320. Targeted 3/3 in 0.092 s; full regression 236/236 in 17.995 s with QRYPTPATH_PQC_LAB=1 PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v. Regression log SHA-256 7c8d8ac9fb3c4b3ede2f957c09e386feb9b58d21a2aabf4c2b4cd90a28c7a793. HTML SHA-256 a1e489edca4cb22871bbb1e3702a3d57b0b5ea6344f6898e88212a76d539350a.

Generate: python -m qryptpath.msp_bilingual --log tests/fixtures/r4c-targeted.log --output demo.html

French and English views preserve budget/staff selection. The 20 engine-computed scenarios carry language-neutral JSON reports with explicit fictional and non-production flags, inventory, schedule, objective and historical evidence references. One CSP-hashed script switches views and creates a local JSON Blob. Three Python tests verify the generated structure, report payloads and script scope. An additional Node.js mocked-DOM exercise passed all 20 scenarios, checking language switching, retained selections and exported payloads. This is not a real browser rendering or download test. No arbitrary customer data, multi-tenant security, server, or public deployment. Translation is scoped to the fixed demo template. Next: real browser qualification in an authorized environment, report presentation and tenant isolation.
