# QryptPath sandbox-only operator qualification

This procedure is not a deployment, payment flow, or production certification.
Use an isolated Linux account and a fresh private directory outside the Git
checkout. Never paste any secret into a chat, command line, issue, or CI log.

## Prerequisites

- An operator-confirmed Taskora sandbox, not Taskora Live or another sandbox.
- A dedicated restricted test API key, with only the read permissions needed
  for account, subscriptions, invoices, invoice payments, payment intents,
  and charges. Verify the permissions in the Stripe dashboard. The local
  prefix check does not establish the provider-side permissions.
- Synthetic subscriptions explicitly assigned to the laboratory. Use the
  exact account, customer, subscription and sandbox price IDs from Stripe.
- For a later local webhook test, separately obtain the test signing secret
  for the dedicated listener; it is unnecessary for the read-only modes.

Prepare an absolute canonical directory owned by the service UID, mode 0700,
under a trusted parent. Create `config.json` and `stripe-read.key` with
mode 0600 and a private editor. Keep them outside Git. Example config
identifiers below are deliberately invalid for real Stripe operations.

```json
{
  "account": "acct_example",
  "prices": {"professional": "price_example_pro", "msp": "price_example_msp"},
  "bindings": [
    {"tenant": "tenant_test", "customer": "cus_example",
     "subscription": "sub_example", "price": "price_example_pro"}
  ],
  "port": 8765
}
```

Place only the restricted test key in stripe-read.key. No live keys.
Run from the exact reviewed checkout, replacing the workspace path:

```sh
python3 -B -m commercial_lab.private_launch --workspace /absolute/private/path --check-only
python3 -B -m commercial_lab.private_launch --workspace /absolute/private/path --probe-only
```

The first command checks account and subscription bindings. The second reads
the full payment chain twice per binding and emits aggregate counts only.
Neither opens a listener nor grants access; workspace initialization can
create an empty private database and a lock file. Exit 0 means the requested
read completed; exit 2 means configuration or preflight refusal; exit 3
means one or more payment observations are unresolved. A failed payment can
produce an unresolved observation in the current strict paid-chain adapter;
do not count this as a verified negative provider result. Compare counts
against the planned fixture outcomes. Do not publish raw API output.

## Remaining gates

At least one current paid test subscription should yield eligible; refunded
and canceled fixtures should yield ineligible when their complete chains
remain readable. Incomplete payments must not yield eligible. The read-only
probe is not a test of webhook signing, provider delivery, renewals, actual
user authentication, paid deliverables, or production reliability.
The foreground listener and actual Stripe CLI forwarding must be qualified
separately, with the dedicated test signing secret and no public tunnel.
Stop after reporting results. Never activate live products or charge real
funds as part of this procedure.

## Paid-tier portal smoke qualification

Use a separate private workspace with exactly two current paid synthetic
subscriptions, one Professional and one MSP, in the authorized Taskora sandbox.
The restricted test read key must be installed locally by the operator.

```sh
python3 -B -m commercial_lab.private_portal_probe --workspace /absolute/private/path
```

This opt-in command reads real sandbox payment chains, uses a disposable
private reconciliation database and tests both local portal paths over HTTP.
Expected: two paid bindings, two reports, one successful MSP fleet request,
one refused Professional fleet request and two successful logout refusals.
Synthetic inventory only; no browser rendering, real webhook, renewal or
external login is qualified. No signing secret is required, no Stripe writes
are made, and the temporary database and loopback listener are removed on
normal exit. Do not expose the listener. A refusal returns exit 2 and must not
be reported as a successful qualification.
