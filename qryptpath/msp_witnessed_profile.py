"""R6.2: explicit offline bootstrap and admission for both managed roots.

No auto-enrollment or recovery. The operator must independently establish
freshness, stop all writers, provision the authority once under its own UID,
and exclude legacy direct access. This does not prevent authority rollback.
"""
from .msp_anchored_portfolio import MutationAnchor
from .msp_cipher_restore import RestoreExternal
from .msp_root_replay_witness import (
    WitnessedMutationAnchor, WitnessedRestoreExternal, _scope, _digest)
from .msp_restore_anchor import _private_root
from .msp_witness_authority_ipc import WitnessClient


def _pair(portfolio, policy):
    if (portfolio.identity != policy.identity or portfolio.client != policy.client
            or portfolio.key == policy.key):
        raise PermissionError('distinct matched roots required')
    _private_root(portfolio.path)
    _private_root(policy.path)
    if portfolio.path.parent.samefile(policy.path.parent):
        raise PermissionError('independent root directories required')


def prepare_fresh_entries(portfolio, policy):
    """Return only authenticated scope/digest pairs, not keys or paths.

    Trusted quiescent bootstrap only; generation zero is not proof of freshness.
    The authority must be provisioned exclusively once by its own operator.
    """
    if type(portfolio) is not MutationAnchor or type(policy) is not RestoreExternal:
        raise PermissionError('fresh dedicated legacy roots required')
    _pair(portfolio,policy)
    entries={}
    for kind,root in (('portfolio',portfolio),('backup-policy',policy)):
        with root._transaction() as db:
            row=root._read(db)
            if row[2]!=0 or row[4] is not None:
                raise PermissionError('unreserved generation-zero root required')
            scope=_scope(kind,root.identity,root.client)
            entries[scope]=_digest(scope,row)
    if len(entries)!=2:
        raise PermissionError('distinct scopes required')
    return entries


def open_witnessed_pair(portfolio_path, policy_path, identity, client_key,
                         portfolio_key, policy_key, *, witness):
    """Open both existing roots against one authenticated authority channel."""
    if type(witness) is not WitnessClient:
        raise PermissionError('isolated witness client required')
    if portfolio_key==policy_key:
        raise PermissionError('distinct root keys required')
    a=WitnessedMutationAnchor(portfolio_path,identity,client_key,portfolio_key,
                              witness=witness)
    b=WitnessedRestoreExternal(policy_path,identity,client_key,policy_key,
                               witness=witness)
    _pair(a,b)
    if a.witness_scope==b.witness_scope:
        raise PermissionError('distinct witness scopes required')
    return a,b
