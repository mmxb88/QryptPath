# Consolidation 06 · Internal review / Revue interne

The exact Desktop from 05 is the base, and 0.6.1 in the hosted installer
harness uses that exact prior payload. 0.6.2 is the integrated review payload.
The Setup is versioned and per-user, with an external Microsoft x64 CRT
precondition, explicit file hashes, a Start Menu shortcut and no data removal.
No unapproved binary is published. Preserve RC02 and af3ca15.
 
Le menu **Preuves et maintenance** présente les outils de recherche,
l’historique par actif et le plan chiffré, à partir des preuves déjà dans
l’index. Les copies de sauvegarde/restauration restent liées au même compte
DPAPI, avec consentement, plafond de 16 Mio et opération sur le fil graphique.
La rotation prépare uniquement une nouvelle copie ; elle n’active rien, et
aucune autorité de génération n’est présumée. La récupération portable reste
verrouillée. L’automatisation de collecte ne constitue pas une alimentation
universelle de toutes les vues historiques.

The tested professional authorization adapter is separate and fail-closed.
No Keycloak/Stripe role is assumed for a local profile. End-to-end provider
qualification, Narrator, system scaling, external human evaluations and
clean customer Windows are distinct acceptance steps.

The SBOM inventory records every file in the sealed Windows payload and the
installed wheel metadata. It maps declared regular and delay-loaded PE imports, but does not assert
that the runtime resolved every DLL, that the dependency graph is exhaustive,
or that redistribution rights are established. No Authenticode signature is applied to the
QryptPath executable; the Inno compiler download is separately hash-pinned
and publisher-verified. Distribution needs exact component license notices,
CRT and native dependency review, and signing authorization. Reference:
[Inno Setup 6.7.4 release](https://github.com/jrsoftware/issrc/releases/tag/is-6_7_4)
and [license](https://raw.githubusercontent.com/jrsoftware/issrc/is-6_7_4/license.txt).
