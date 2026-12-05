"""Explicit two-store recovery for stable, exclusively held local snapshots."""
from .msp_restore import inspect_snapshot
from .msp_witness import validate
from .msp_sqlite import encode


def recovery_status(witness, snapshot, key):
    """Observe the gap; never treat an observed descendant as authorization."""
    if witness.path.samefile(snapshot): raise ValueError('snapshot is witness')
    with witness._transaction() as db:
        current = witness._read(db)
        actual = validate(inspect_snapshot(snapshot, key, anchor=current))
        return dict(status='aligned' if current == actual else 'pending-review',
                    witness=current, observed=actual, runtime_authorized=False)


def reconcile(witness, snapshot, key, previous, approved):
    """Advance only to an independently approved exact checkpoint; never replay work.

    The caller must hold exclusive control of the stable snapshot and witness
    and must independently establish the approval. No runtime admission is implied.
    """
    previous, approved = dict(validate(previous)), dict(validate(approved))
    if witness.path.samefile(snapshot): raise ValueError('snapshot is witness')
    with witness._transaction() as db:
        current = witness._read(db)
        if current != previous and current != approved:
            raise ValueError('recovery witness conflict')
        actual = validate(inspect_snapshot(snapshot, key, anchor=previous))
        if actual != approved:
            raise ValueError('recovery approval mismatch')
        changed = current != approved
        if changed:
            db.execute('UPDATE checkpoint SET payload=? WHERE id=1', (encode(approved),))
        return dict(status='aligned', changed=changed, checkpoint=approved,
                    replay_executed=False, runtime_authorized=False)
