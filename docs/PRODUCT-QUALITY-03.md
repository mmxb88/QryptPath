# Product Quality 03 — QryptPath / Qualité produit 03

**Review only / Candidat source et laboratoire uniquement.** Candidate `6390e0989872cbe933de44daa8c9ac42dfc04110`; parent `da8e3affe71239486c06b0b0a6271fa3f122192c`; RPM follow-up `0723c14c195207fccdba1e886515655ec24b1c07`. No QryptPath release, customer data, installation on the usual PC, security configuration change, payment, deployment or relay restart.

## Decisions and scope / Décisions et périmètre

The new local SQLite index can import several bounded observation registers into one database for one tenant. It keeps exact source bytes by digest, scopes machine aliases by operator-supplied fleet, and preserves every observed source link when otherwise-identical observations are deduplicated. The certificate fingerprint can link inventory, PKI and TLS claims; identical mapped library names across applications are a hint, not proof of one binary/version/operation. SSH imported extracts stay unverified. Groups, signatures, certificate identities and process attribution are kept separate. No evidence from another tenant is accepted by this API; this is not an authenticated organization or MSP boundary. Storage remains local plaintext in a trusted directory and is not intended for real customer data.

Le tableau FR/EN distingue les métadonnées contradictoires, les observations trop anciennes, l’échange hybride avec authentification classique et les preuves manquantes. Il ordonne les prochaines actions et affiche les liens de provenance. Aucune donnée manquante ne devient une preuve de compatibilité, de confiance ou de réussite de migration. La politique de fraîcheur utilise les horodatages rapportés, pas une horloge attestée. Les dépendances de production et la correspondance d’un nom de machine entre sources doivent être confirmées par l’opérateur.

## SQLite benchmark / Mesures de l’index

Linux cloud, Python 3.12, SQLite 3.53.1, generated metadata and **one** database per workload. One ingestion/export/reopen/integrity check per size; 21 paired searches for the same known target rows and provenance on the same database. SQL indexed lookup versus forced table scan with corresponding query plans; not a before/after human-productivity study.

| Observations | Ingest wall | Median search, indexed / scan | p95, indexed / scan | DB on disk | Peak RSS | Progressive export |
|---:|---:|---:|---:|---:|---:|---:|
| 100,000 | 3.48 s | 0.113 / 20.309 ms | 0.208 / 32.117 ms | 124.7 MB | 23,552 KiB | 1.18 s |
| 1,000,000 | 31.15 s | 0.144 / 170.221 ms | 0.231 / 201.870 ms | 1.248 GB | 24,320 KiB | 10.06 s |

The 100k streamed annex used 60.79 MB raw and 1.12 MB gzipped, with exact SHA-256 after decompression (98.16% less for this repetitive workload). Gzip compresses the NDJSON evidence annex, not a newly qualified CBOM. The export includes provenance digests; exact source bytes are recoverable from the original index. It is not a standalone backup. SQLite's local database size is still material. Nine product tests include process exit before and after COMMIT, reopening, integrity, retry/idempotence, exact-source retrieval, cross-tenant refusal and an interrupted export without a completion footer. An additional short continuity run reopened the database 19 times over 75.0 seconds, with 372 read checks and final integrity OK; not a 24-hour endurance, hardware power loss or concurrent production workload test.

The automated dashboard fixture returned 2,880/2,880 expected decisions across repeated lookup modes. Warm median 13.167 → 1.484 ms when grouping observations instead of rescanning identical fixture evidence. No analyst has been timed with versus without the product; no human time savings claimed. The FR/EN integration also renders the persistent-index decision output.

## Native coverage / Qualification réelle

- Debian 13 WSL2 already running on an authorized PC: selected exact collector functions from the pinned product blob compare **6/6** in-scope cryptographic packages to real dpkg-query (194 installed in that environment). No package installation or database write. This proves selected installed inventory, not use of a library in a handshake.
- Isolated Linux OpenSSL 3.5.10: compatible provider measured real TLS 1.3 controlled connections. Independent listener/process identity stayed consistent over each connection. Negotiated X25519 → X25519MLKEM768 with classical ECDSA authentication unchanged; same cert fingerprint in TLS, supplied inventory and CBOM. The two mapped library names are not proof of the version that executed each primitive.
- Windows 10 x64: native OS certificate stores and file metadata were observed read-only. This did not qualify RC02 or an installed Desktop workflow; the distinct authorized test PC was not accessible.
- Fedora 43 / RPM 6.0.2 on a standard GitHub-hosted Ubuntu 24.04 x64 runner: actual disposable Fedora package database, 142 total records and 5 in scope; product result matched the selected records and independently queried openssl-libs. [Run 3](https://github.com/mmxb88/QryptPath/actions/runs/49162026871), selected parser 0.23 ms once. The first two runs exposed an architecture-less RPM key pseudo-record, then its 40-hex-character fingerprint form. The fix excludes only the recognized RPM trust-key record shapes, not installed architecture-less application packages. No packages installed on the regular PC.
- No authorized comparable IBM/SandboxAQ benchmark or CBOMkit importer result. No claim of superiority or interoperability beyond previously validated CycloneDX schema and preserved provenance.

## Reproduce / Reproduction

```sh
PYTHONPATH=.:tests python -m unittest -v test_quality_index03
PYTHONPATH=.:tests python tests/benchmark_quality_index03.py 100000
PYTHONPATH=.:tests python tests/benchmark_quality_index03.py 1000000
PYTHONPATH=.:tests python tests/measure_quality03_export.py
```

Reserve at least 3 GB free in a disposable private Linux workspace for the million-row run; use a test directory only. Do not move this lab SQLite design into production. Next: long-duration mixed workload, provenance-rich synthetic cases, operating-system access and encrypted storage qualification, measured user comparison, then the authorized Windows Setup-to-report gate and separate AD CS/multicloud/MSP gates.
