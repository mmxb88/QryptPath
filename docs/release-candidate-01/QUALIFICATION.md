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
| Windows x64 Desktop setup | A private unsigned lab build installed the Tk planner and exported its first report using its bundled Python, Tcl/Tk and cryptographic packages. Install, upgrade, rollback and retirement were tested on exact application sources fc51484 and d211122; nine synthetic data files stayed byte-identical. The failure before activation was injected, not a physical power cut. No commercial WinForms/Keycloak/Stripe workflow is included in this setup proof. |
| Commercial R28 | Not qualified as a complete Desktop–Keycloak–Stripe flow. Taskora Test only; no payment. |
| Product Hunt | This packet makes no change to the scheduled launch. |

Do not publish a build, binary, certificate, private evidence, or license statement for unverified dependencies from this packet. The fictional evaluation can be repeated without a network connection using the source checkout.

The exact private setup used Python 3.14.5. This source branch contains build tools only. Rebuild on a maintained, verified full x64 runtime, complete the third-party redistribution notices, and requalify the new exact build before considering publication. Newer source changes on the review branch are not automatically part of the tested setup.
