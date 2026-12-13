"""Test-only reconciliation worker boundary.

A trusted provider adapter must authenticate its own account, obtain complete
payment evidence from the provider and normalize it to Evidence. This module
does not implement Stripe transport, verify an adapter's identity, or accept
client-supplied evidence. No live payment or network operation is implemented.
"""
from .entitlements import Binding, Evidence, token
from .reconciliation import begin, finish

MAX_FETCH_SECONDS = 30

def reconcile(database, binding, *, adapter, expected_account, clock):
    """Invalidate before fetching, commit only bounded matching evidence.

    The adapter and clock are trusted server-side dependencies. The adapter
    returns a fresh Evidence snapshot, not a webhook payload. A failing or
    superseded attempt leaves its generation without a grant. A newer valid
    generation is not overwritten. Exceptions from storage remain visible.
    """
    if (type(binding) is not Binding or not token(expected_account)
            or binding.account != expected_account
            or getattr(adapter, "account", None) != expected_account
            or getattr(adapter, "livemode", None) is not False
            or not callable(getattr(adapter, "fetch", None)) or not callable(clock)):
        raise ValueError("test provider scope refused")
    started = clock()
    generation = begin(database, binding, now=started)
    refs=None
    try:
        from .stripe_reader import SandboxAdapter
        if type(adapter) is SandboxAdapter:
            evidence,refs=adapter.fetch_with_references(binding)
        else:
            evidence=adapter.fetch(binding)
    except (OSError, ValueError, TimeoutError):
        return {"committed": False, "reason": "provider-unavailable",
                "laboratory_only": True}
    completed = clock()
    if (type(completed) is not int or not started <= completed <= started + MAX_FETCH_SECONDS
            or type(evidence) is not Evidence
            or type(evidence.reconciled_at) is not int
            or not started <= evidence.reconciled_at <= completed):
        return {"committed": False, "reason": "invalid-provider-observation",
                "laboratory_only": True}
    try:
        stored=finish(database,binding,generation,evidence,now=completed,provider_refs=refs)
        if stored["committed"] is not True:
            return {"committed":False,"reason":"ambiguous-provider-reference","laboratory_only":True}
    except ValueError:
        return {"committed": False, "reason": "reconciliation-refused",
                "laboratory_only": True}
    return {"committed": True, "reason": "evidence-stored",
            "laboratory_only": True}
