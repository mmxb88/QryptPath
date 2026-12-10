# QryptPath paid offerings — readiness contract (draft)

Status: preparation only. No paid subscriptions are available for purchase. No production qualification, support SLA or redistribution approval is implied.

## Product boundary

The existing MIT-licensed source, including existing collectors, local inventory, encrypted register, CBOM export and migration planning, remains available under its existing license. No paywall, remote authorization dependency or retroactive restriction on MIT rights is introduced. Optional future services can be commercialized separately; do not treat already published MIT code as exclusive paid functionality.

| Edition | Monthly catalog amount | Scope |
| --- | --- | --- |
| Community | Free | Existing MIT software, self-managed. Experimental research; synthetic laboratory data only at current qualification stage. |
| Professional | CAD 29 | Proposed additional managed report delivery, signed update distribution when qualified, and defined support service. |
| MSP | CAD 99 | Proposed additional managed multi-organization reporting, tenant-isolated fleet supervision and support service. |
| Enterprise | Quote | Not a catalog subscription; scope to be agreed individually. |

These additional services are proposed, not delivered. Do not advertise them as available. Define usage limits, support hours, cancellation terms, privacy, data retention, and service scope before accepting orders.

## Billing boundaries

- Two inactive live catalog products and CAD monthly recurring prices have been prepared. Do not create customers, subscriptions, charges, invoices or public checkout links in live mode during development.
- Use a separate authorized test environment for integration. Never copy live credentials into source, client software, CI logs or fixtures.
- Use hosted Checkout for a later self-service flow; verify available features, taxes and account eligibility before activation.
- Keep Stripe API secrets and webhook signing secrets on the billing service only. The MIT client requires no Stripe credentials and continues offline without an entitlement service.
- Map the exact allowed price identifiers, mode and account to service tiers in server-side configuration. A redirect, customer-supplied price or metadata, email address alone, or a successful Checkout page is not evidence of entitlement.
- Associate a verified account and organization with a Stripe customer through an authenticated server-side checkout initiation. Never grant access based on an arbitrary customer identifier supplied by a client.
- Verify webhook signature over raw bytes with a bounded timestamp tolerance. Persist event IDs and enforce idempotence; reconcile with authoritative Stripe subscription state when events are duplicated, delayed, or reordered. Reject wrong mode, account, price, tenant or customer.
- Grant only the separately operated paid service when the authoritative subscription meets the documented paid entitlement policy. Define explicit behavior for trial, unpaid, past-due, cancellation at period end, refunds, and provider outages before launch. A billing outage must not prevent existing MIT local functions or access to local data.
- Do not send inventories, hostnames, certificate material, keys, or organization data to Stripe. Keep billing metadata minimal and separate from observations.
- The operator currently reports not collecting GST/QST. Automatic tax collection has not been activated. Reassess obligations, registrations, product tax category and price tax behavior before public sale; this is not a tax exemption determination.

## Release gates (all mandatory before paid launch)

1. Specify separately delivered paid services and acceptance criteria; retain existing MIT capabilities.
2. Qualify production security, privacy, legal redistribution and service terms; current synthetic-only laboratory status is not production certification.
3. Implement isolated test billing service with authenticated tenant binding, signed webhooks, replay protection, durable reconciliation and server-side authorization.
4. Demonstrate real sandbox lifecycle: subscribe, renew, cancel, failed payment, duplicate and out-of-order event, wrong tenant/price/mode, restart recovery, and loss of entitlement; no live funds.
5. Qualify cross-tenant isolation and export/delete operations; default to least privilege and no secret disclosure.
6. Qualify paid service end-to-end with actual deliverables; provide support and cancellation instructions.
7. Obtain explicit operator approval of production terms, tax setup and activation; verify product state and checkout price again.
8. Publish only truthful customer-facing availability, with no claim of guaranteed PQC compliance, security certification or proven cryptographic usage.

Until all gates pass, keep catalog products inactive. The public Community license is unchanged.
