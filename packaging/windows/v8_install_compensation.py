"""Synthetic first-install compensation contract. No production or SCM adapter."""
import hashlib
import json
import re

STEPS = ('stage', 'grant', 'register', 'start')
ABSENT = 'absent'
OWNED = 'owned'
OTHER = 'other'


def install(adapter, *, authorized=False):
    """Single writer only; adapter must prove identities and persist private data.
    A failed action may have changed state. Reconcile instead of trusting exceptions.
    Do not compensate an initially occupied resource or an ambiguous identity.
    """
    if authorized is not True:
        raise PermissionError('explicit synthetic authorization required')
    baseline = adapter.private_digest()
    if not isinstance(baseline,str) or not re.fullmatch('[0-9a-f]{64}',baseline):
        raise ValueError('invalid private digest')
    if any(adapter.state(step) != ABSENT for step in STEPS):
        raise ValueError('existing or ambiguous installation refused')
    attempted = []
    try:
        for step in STEPS:
            attempted.append(step)
            adapter.apply(step)
            if adapter.state(step) != OWNED:
                raise ValueError('step readback refused')
        if any(adapter.state(step) != OWNED for step in STEPS):
            raise ValueError('final readback refused')
        return dict(status='installed-synthetic', installation_authorized=False)
    except Exception:
        # The adapter must never erase private state. If private state changed,
        # refuse destructive compensation; keep material for operator recovery.
        if adapter.private_digest() != baseline:
            return dict(status='blocked-private-changed', installation_authorized=False)
        for step in reversed(attempted):
            try:
                state = adapter.state(step)
                if state == OTHER:
                    raise ValueError('ambiguous identity')
                if state == OWNED:
                    adapter.undo(step)
                elif state != ABSENT:
                    raise ValueError('unknown state')
                if adapter.state(step) != ABSENT or adapter.private_digest() != baseline:
                    raise ValueError('rollback readback refused')
            except Exception:
                return dict(status='blocked-rollback', installation_authorized=False)
        if any(adapter.state(step) != ABSENT for step in STEPS):
            return dict(status='blocked-rollback', installation_authorized=False)
        return dict(status='rolled-back', installation_authorized=False)
