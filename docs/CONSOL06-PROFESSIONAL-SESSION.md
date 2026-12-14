# Professional identity review / revue d’identité professionnelle

The adapter consumes the existing R23 HTTPS GET /api/desktop/subscription
contract from the R26 lineage. It is not a new entitlement engine. The server
must authenticate Keycloak and derive the tenant, then check reconciled
Stripe Test evidence with LocalAccess. The client never accepts an organization
picker or an unverified token payload as a binding. Its configured origin and
CA are trusted deployment inputs, never settings supplied by an organization.

Use a separately authenticated OAuth/PKCE session to supply BoundIdentity and
a volatile token. Check guard(feature) off the Tk thread at admission and just
before a sensitive operation. Revoke and close the view when logout, changed
identity, an invalid/expired projection or unavailable service is detected;
do not fall back to local admin. The adapter returns reviewer only; no
administrator or permitted maintenance role can be inferred from R23.
A valid projection missing the requested feature denies just that operation.
No background requests or middleware is enabled by adding this module.

R23 strips the server generation from its reply and projects no per-user
role. Guard calls are not atomic with a local publish and cannot revoke
bytes already emitted. A future professional writer integration must perform
authorization in the actual commit domain, or enforce a generation fence
and qualified policy; enabling local maintenance from this adapter is
prohibited. R23–R26 historically qualified bounded API/TLS and identity
components; R27’s reported refresh was local and synthetic. Real Windows
browser-to-Keycloak-to-Stripe Taskora Test Desktop enrollment and rights
invalidation (with both Professional and MSP participants) remain to be
run in an authorized isolated environment. No actual provider calls were
made by these contract tests.
