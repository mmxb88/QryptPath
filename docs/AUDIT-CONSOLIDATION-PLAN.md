# QryptPath — full repository audit and consolidation

Status: started 2026-12-07; no global audit clearance. All historical refs, published releases and exact R2 review archive remain unchanged.

## Frozen starting points

- main a5d47f1e88e7d4cb0ec89e760b2145778639d84d (77 tracked blobs)
- gh-pages 55a2247b7faf4cb68ac0b153adffb0df5d3a393d (10 blobs)
- msp-pilot-v0.1-candidate 814a3e24dcf49b5d6bbaf6a3a2f1f122e983b3c1 (1,025 blobs)
- qualification/alpha520-first-tenant-r1 2029947bf947c7cc8148e58308ea8d77ff7d931e (1,117 blobs; 162 qryptpath Python modules; 279 test-directory files)
- 164 branch names enumerated through two REST pages. Historical branches are not 164 independent products. Deduplicate unchanged blobs; retain historical evidence.
- Public Windows pilot v0.1.0-msp-pilot.1-win-lts, separate Alpha 18 source release, and owner-held R2 ZIP are distinct distribution scopes.

## Work packages and gates

| ID | Scope | Acceptance |
|---|---|---|
| A01 | refs, tags, dependencies between profiles, release provenance | immutable inventory, ancestry and deduplicated blob map; no destructive history rewrite |
| A02 | portable core, parsers, evidence graphs | bounded input, deterministic outputs, negative tests, reference output preserved |
| A03 | cryptography, SQLCipher, DPAPI, recovery key custody | key lifecycle and threat model reviewed; misuse/tamper tests; no new crypto primitive |
| A04 | RBAC, RPC, Windows service, trust boundaries | explicit authorization, no cross-tenant bypass, platform-specific verification |
| A05 | audit, backup, recovery, crash consistency | coherent receipts, failure preservation, adversarial and interruption tests |
| A06 | TLS/SSH/PKI/PQC and TPM experiments | distinguish reported vs negotiated vs verified; interoperability scope and independent evidence |
| A07 | scheduler correctness, bounds, resource use | oracle comparisons, bounded infeasibility claims, reproducible time/RSS data |
| A08 | packaging, lock files, supply chain, licenses | provenance, reproducible inventory, exact artifact hash and explicit distribution decision |
| A09 | CLI, desktop and accessibility | functional workflows; real GUI evaluation, no mock product screenshots |
| A10 | README, web, security reporting and scope | verifiable claims, working links, coherent version and attribution |
| A11 | integration | regression of each affected profile; separate native and portable evidence; explicit release admission |

## Initial findings (reviewed source only)

- A02-001: SSH parser accepts bare CR separators while TLS rejects them. Normalize the policy to LF/CRLF, with tests for all three SSH source types.
- A02-002: direct portable plan API limits asset count but not total dependency references before allocation and sorting; the CLI byte cap does not protect callers of the Python API. Introduce a documented conservative aggregate bound and test exact limit and one over.
- A10-001: SECURITY.md still says to report after the repository is created, and describes only the historical core rather than the other published profiles. Provide an actual private reporting path conditional on GitHub configuration, distinguish profiles, and avoid encouraging public vulnerability disclosures.
- A11-001: default branch contains no workflow enforcing its portable regression suite. Add narrow least-privilege CI for the audit branch; only promote after results. Existing candidate workflows must not be automatically rerun.
- A01-001: branch count and profile divergence warrant consolidation; not evidence that all old branches contain defects. No deletions.

## Rules

Use exact pinned commits; record source and test hashes, actual runner identity and results. Historical receipts remain historical. Do not claim full review from a tree inventory, syntax check or test count alone. Never expose private keys, customer data, or unapproved binaries. No payment, new release, Product Hunt edit, or replacement of qualified R2 implied.

Current scope: main source review initiated; candidate trees enumerated, not yet line-by-line reviewed. Direct clone in local container blocked by DNS. A controlled GitHub Actions source inventory and portable regression will support further local inspection. Findings need tests before promotion. 
