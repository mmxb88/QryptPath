"""Authenticated, single-advance recovery approvals for a trusted local witness."""
import hmac
import time
from .msp_witness import validate, HEX
from .msp_restore import inspect_snapshot
from .msp_sqlite import encode, MAX_REV

MAX_TTL = 300 * 10**9


def _key(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('invalid key')
    return key


def _instant(now):
    if type(now) is not int or not 0 <= now <= MAX_REV:
        raise ValueError('invalid time')
    return now


def _payload(previous, approved, issued, expires):
    previous, approved = dict(validate(previous)), dict(validate(approved))
    issued, expires = _instant(issued), _instant(expires)
    if (previous['instance'] != approved['instance'] or
            approved['sequence'] <= previous['sequence'] or
            approved['highwater'] < previous['highwater'] or
            not 0 < expires-issued <= MAX_TTL):
        raise ValueError('invalid approval scope')
    return dict(purpose='qryptpath-recovery-v1', previous=previous, approved=approved,
                issued=issued, expires=expires)


def issue(approval_key, previous, approved, issued, expires):
    """Trusted approver only; never expose as a signing oracle to clients."""
    payload = _payload(previous, approved, issued, expires)
    return dict(payload=payload, mac=hmac.digest(_key(approval_key), encode(payload).encode(), 'sha256').hex())


def apply(witness, snapshot, state_key, approval_key, envelope, clock=time.time_ns):
    """Strict compare-and-swap consumes approval by advancing the witness.

    Requires independently protected witness, keys, trusted clock and exclusive
    control of stable snapshot. Not a replacement for runtime admission.
    """
    if hmac.compare_digest(_key(state_key), _key(approval_key)):
        raise ValueError('keys must be distinct')
    if type(envelope) is not dict or set(envelope) != {'payload','mac'}:
        raise ValueError('invalid approval')
    p, mac = envelope['payload'], envelope['mac']
    if (type(p) is not dict or set(p) != {'purpose','previous','approved','issued','expires'} or
            p['purpose'] != 'qryptpath-recovery-v1' or type(mac) is not str or not HEX.fullmatch(mac)):
        raise ValueError('invalid approval')
    p = _payload(p['previous'],p['approved'],p['issued'],p['expires'])
    expected = hmac.digest(approval_key,encode(p).encode(),'sha256').hex()
    if not hmac.compare_digest(mac,expected): raise PermissionError('approval authentication failed')
    if witness.path.samefile(snapshot): raise ValueError('snapshot is witness')
    with witness._transaction() as db:
        now = _instant(clock())
        if not p['issued'] <= now < p['expires']: raise PermissionError('approval outside validity')
        current = witness._read(db)
        if current != p['previous']: raise PermissionError('approval already used or stale')
        actual = validate(inspect_snapshot(snapshot,state_key,anchor=current))
        if actual != p['approved']: raise PermissionError('approval snapshot mismatch')
        if not p['issued'] <= _instant(clock()) < p['expires']: raise PermissionError('approval outside validity')
        db.execute('UPDATE checkpoint SET payload=? WHERE id=1',(encode(actual),))
        return dict(checkpoint=actual, approval_consumed=True, runtime_authorized=False)
