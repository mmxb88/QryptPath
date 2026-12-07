# Alpha 5.11 — Native desktop integration candidate

The prior Alpha 5.10 campaign (47792495500) was still in progress when this candidate was prepared. Do not interpret its status as a pass. This new harness is not yet executed or admitted.

The harness uses the actual Desktop widgets, actual Client and default native named-pipe RPC under the dedicated Windows client SID. It exercises the real preview, explicit cancellation, save, dashboard, revision history and logout buttons. Only file selection and confirmation dialog responses are controlled. It retains the six RPC requests per cycle and the existing server-side cross-tenant denial. The root is withdrawn; this is functional widget qualification, not appearance or manual usability validation.

The candidate is intended for the existing hosted-only transactional SCM harness, with exact Alpha5.10 server and client source and locked wheels. Do not execute on a personal workstation by overriding hosted-runner guards. Require the prior campaign outcome before activating a new build. No additional Actions workflow is triggered by this commit.

Potential blocker: availability of a Tk desktop and writable temporary directory under the distinct non-admin Windows account. If unavailable, record a failure or blocked environment, not a simulated pass. No public distribution or production authorization.
