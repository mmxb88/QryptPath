"""Synthetic-only entitlement policy for separately hosted future services.

Not a Stripe adapter, authentication service, or deployable billing server.
Inputs must originate from trusted server-side bindings and reconciled
provider evidence, never from a client request. This laboratory refuses live
mode and has no network, credential, payment or MIT-client dependency.
"""
from dataclasses import dataclass
import re

MAX_AGE = 120
TOKEN = re.compile(r"[A-Za-z0-9_-]{1,128}", re.ASCII)
SERVICES = {
    "professional": frozenset(("managed-reports",)),
    "msp": frozenset(("managed-reports", "fleet-supervision")),
}

@dataclass(frozen=True)
class Binding:
    account: str
    tenant: str
    customer: str
    subscription: str
    price: str

@dataclass(frozen=True)
class Evidence:
    account: str
    tenant: str
    customer: str
    subscription: str
    price: str
    livemode: bool
    status: str
    quantity: int
    period_start: int
    period_end: int
    reconciled_at: int
    paid: bool
    refunded: bool
    disputed: bool
    cancel_at_period_end: bool

def token(value):
    return type(value) is str and TOKEN.fullmatch(value) is not None

def decide(binding, evidence, *, account, prices, tenant, service, now):
    """Return a conservative lab decision; no grace or trial access.

    'paid' means independently reconciled payment for the exact billed
    period. False/unknown refund or dispute evidence must not be assumed.
    A future Stripe adapter must establish all these facts independently.
    """
    def deny(reason):
        return {"allowed": False, "tier": None, "reason": reason,
                "laboratory_only": True}
    if (type(binding) is not Binding or type(evidence) is not Evidence
            or type(now) is not int or now < 0
            or not token(account) or not token(tenant)
            or type(service) is not str or type(prices) is not dict
            or set(prices) != {"professional", "msp"}
            or not all(token(v) for v in prices.values())
            or len(set(prices.values())) != 2):
        return deny("invalid-policy-input")
    for key in ("account", "tenant", "customer", "subscription", "price"):
        expected = getattr(binding, key)
        actual = getattr(evidence, key)
        if not token(expected) or not token(actual) or actual != expected:
            return deny("binding-mismatch")
    if binding.account != account or binding.tenant != tenant:
        return deny("binding-mismatch")
    if evidence.livemode is not False:
        return deny("live-mode-refused")
    tier = next((k for k, v in prices.items() if v == binding.price), None)
    if tier is None or service not in SERVICES[tier]:
        return deny("service-not-entitled")
    if type(evidence.quantity) is not int or evidence.quantity != 1:
        return deny("unsupported-quantity")
    times = (evidence.period_start, evidence.period_end, evidence.reconciled_at)
    if any(type(t) is not int or t < 0 for t in times):
        return deny("invalid-time")
    if not evidence.period_start <= now < evidence.period_end:
        return deny("outside-paid-period")
    if not evidence.period_start <= evidence.reconciled_at <= now:
        return deny("invalid-reconciliation-time")
    if now - evidence.reconciled_at > MAX_AGE:
        return deny("stale-reconciliation")
    if type(evidence.status) is not str or evidence.status != "active":
        return deny("subscription-not-active")
    if (evidence.paid is not True or evidence.refunded is not False
            or evidence.disputed is not False
            or type(evidence.cancel_at_period_end) is not bool):
        return deny("payment-not-eligible")
    return {"allowed": True, "tier": tier, "reason": "eligible-lab-evidence",
            "laboratory_only": True}
