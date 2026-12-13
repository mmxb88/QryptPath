# RELEASE-CANDIDATE-01 — source evaluation packet

Scope: evaluation materials, not a claim of release readiness. The component
manifest covers this packet only. A full per-file dependency and license manifest
belongs with the exact setup build; it cannot be inferred from this list.

| Boundary | Evidence / status |
| --- | --- |
| Consolidated historical Windows suite | 116/116 on local CONSOLIDATION-02, split between the host Tk runner and the autonomous scheduler runner. This is not a test of the downloadable setup. |
| Native Windows runtime lifecycle | Install, upgrade, rollback and retirement of the standalone runtime were exercised in an isolated directory; synthetic DPAPI/checkpoint files retained the same bytes. This is distinct from the signed Desktop installer and from update-after-power-loss qualification. |
| TLS and PKI | Local native TLS 1.3, classical and hybrid key exchange, independently verified lab certificate paths, and opt-in export; not a production trust or authentication claim. |
| AD CS | Synthetic evidence import and scoped dependency review; no live domain laboratory claim. |
| Windows x64 Desktop distribution | Setup, isolation and first-report evidence must be checked on the exact delivered candidate; no publisher signature is asserted by this source packet. |
| Commercial R28 | Not qualified as a complete Desktop–Keycloak–Stripe flow. Taskora Test only; no payment. |
| Product Hunt | This packet makes no change to the scheduled launch. |

Do not publish a build, binary, certificate, private evidence, or license statement for unverified dependencies from this packet. The fictional evaluation can be repeated without a network connection using the source checkout.
