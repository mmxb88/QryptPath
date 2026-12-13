# QryptPath — Product Quality 01 / Qualité produit 01

**Statut / status:** Linux cloud lab, source review only. No production, installer, or MSP admission. RC02 and af3ca15 remain unchanged. No customer data or external endpoints used.

## Résultat observé / Observed

Source de départ / baseline: `af3ca152cc8eb01f7e1c69bd726691cf3d02935c`. Debian 13, Python 3.12.16, cryptography 50.0.0, OpenSSL 3.5.10. The original native TLS workflow failed before connecting on this maintenance version. The candidate admits exactly 3.5.6 or 3.5.10 when CLI and library versions match. Nothing widens the loopback scope, certificate checks or timeouts. Eight existing native/parser controls pass on the candidate in 1.481 s; no change to the assertions. Four additional version-denial vectors run in the product acceptance script.

| Evidence | Observed | Boundary |
|---|---|---|
| Read-only Linux public CA inventory | 151/151 distinct SHA-256 values equal a separate OpenSSL enumeration, then preserved in the CBOM; 0 missing/extra on this input | Certificate presence is not usage, verified trust, or revocation coverage. Only one OS bundle. |
| Python inventory and live selected application | 2 declared Python package records and libssl.so.3 + libcrypto.so.3 actually mapped in the lab process | Package metadata is not a deployed version or proof of usage; mapped names are not version attestations. |
| Controlled TLS change | X25519 → X25519MLKEM768. The TLS suite, leaf and ECDSA handshake signature stayed the same. Separate tests also observed ML-DSA-44 and -65 handshake signatures. | A hybrid group is not a post-quantum authentication result. The endpoint is loopback; fixtures use ephemeral keys. |
| Operational output | TLS evidence exported to CycloneDX 1.6; dependency to the CA kept as operator-declared; FR/EN reports exported separately. | No automatic merge into a production plan. No external validation of the CBOM schema in this run. |
| Tenant guard | Foreign register rejected on merge; repeat source deduplicated. | Not a distributed authorization test or evidence of MSP tenant isolation. |
| Elapsed and resources | 1.170 s; child peak RSS 31,484 KiB for this run including independent reference comparison. | One run, not p95, fleet scale, end-user time, or long-run stability. |

Le certificat historique à numéro de série non positif est toujours lu par la version actuelle de cryptography, qui annonce un futur refus. Ne pas masquer l’avertissement ni l’assimiler à une révocation. Tester le futur changement et préserver un inventaire partiel avec anomalie explicite plutôt que faire disparaître silencieusement la preuve.

### Décision d’exploitation / Operational decision

Le changement de groupe est démontré dans ce laboratoire. L’authentification et la dépendance à l’autorité restent classiques dans ce scénario avant/après : garder la vérification de la chaîne et de la compatibilité des clients dans le plan. Aucun coût, calendrier de déploiement, ni compatibilité fournisseur n’est déduit. The decision is evidence-backed for this lab only, not for other assets or clients.

## Admission suivante / Next release gates

1. **Go/no-go packaging:** exact RC02 hash; clean authorized Windows x64 tests for install, runtime, GUI, exports, upgrade, recovery and uninstall. Record explicit Windows edition and build. Windows 10/11/Server are separate targets; no extrapolation. Use an authorized AD/AD CS lab (read-only) before any customer evaluation.
2. **Representative Linux coverage:** explicitly enumerated software and endpoints, separate known inventory/observed usage denominators; add package database, SSH and service-to-library paths. Mark unsupported or unknown instead of green. Track certificate parse failures separately.
3. **Hybrid/cloud/portfolio readiness:** use only scoped inventory sources in authorized sandbox accounts. Measure duplicates and freshness across sources. Test two isolated organizations and audit cross-scope access, export, revocation and recovery before admitting an MSP pilot. No cloud-account connection or outreach was performed.
4. **Measurements to report:** source-specific precision, recall and unknown/coverage rates; number of decisions with evidence links; analyst time from collection to correct prioritized recommendation before/after; median and p95 elapsed time, peak RAM, CPU and disk over proposed 1k/10k/100k records, cold/warm runs, plus a proposed 24-hour stability run. These are benchmark targets, not achieved volumes. Mandatory for admission: no unauthorized cross-organization access, no silent missing evidence, no invalid CBOM cross-references, and no loss of data in the approved upgrade/recovery matrix.
5. **Pilot:** only after admission, a scoped practitioner evaluation using an authorized lab. Same task and allowed sources with and without the product. Track time to decision, dependency mistakes and verification after one known change. No real customer data or external recruitment without consent.

## Competitive benchmarks / Références

- [IBM Guardium Quantum Safe](https://www.ibm.com/docs/en/gdsc/3.x?topic=guardium-quantum-safe): enterprise inventory, prioritization and remediation workflows.
- [SandboxAQ AQtive Guard](https://docs.aqtiveguard.com/impact-assessment/): impact of TLS changes on clients; dependency graphs and impact analysis are not exclusive product advantages.
- [CBOMkit](https://github.com/cbomkit/cbomkit): open-source crypto discovery on code; compare within its source-code scope and test CBOM interop, not native collection outside that scope.

No competing product ran here. Hypothesis to demonstrate: without moving data outside the approved boundary, an administrator/MSP can reach a correct migration decision faster and reproduce it from date-stamped evidence. Use the same ground truth and explicit matching scope for each product. The [CISA/NIST/NSA migration guidance](https://www.cisa.gov/sites/default/files/2023-08/Quantum-Readiness%20-%20Migration%20to%20Post-Quantum%20Cryptography_508c.pdf) informs the asset criticality and dependency gates.

## Reproduction

From the pinned source checkout, apply the included patch and place the supplied script under `tests/`. Run:

```sh
PYTHONPATH=.:tests python -m unittest -v test_tls_openssl_loopback_04 test_tls_mldsa_loopback_05 test_tls_session_readiness_06
PYTHONPATH=.:tests python tests/product_quality_linux.py --cert-bundle /etc/ssl/certs/ca-certificates.crt --authorized
```

Use only a selected local public certificate file with permission. Fingerprints and keys from the lab are not included in this evidence bundle; no secrets, customer data, binary, credentials, or installable candidate.
