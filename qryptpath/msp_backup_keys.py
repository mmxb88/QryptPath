"""Externally anchored backup-key admission policy; no secret storage or CAS."""
import hashlib
import hmac
from .msp_backup_intent import stage, finish
from .msp_sqlite import encode, MAX_REV
from .msp_witness import HEX

MAX_KEYS = 1024


def key_id(key):
    if type(key) is not bytes or len(key) != 32:
        raise ValueError('32-byte backup key required')
    return hashlib.sha256(b'qryptpath-backup-key-v1:' + key).hexdigest()


def reference(policy):
    if (type(policy) is not dict or set(policy) != {'epoch', 'keys'}
            or type(policy['epoch']) is not int or not 1 <= policy['epoch'] <= MAX_REV
            or type(policy['keys']) is not dict or not 1 <= len(policy['keys']) <= MAX_KEYS):
        raise ValueError('invalid backup key policy')
    keys = policy['keys']
    if any(type(k) is not str or not HEX.fullmatch(k) or type(v) is not str
           or v not in ('active', 'retired', 'revoked') for k, v in keys.items()):
        raise ValueError('invalid key history')
    if list(keys.values()).count('active') > 1:
        raise ValueError('multiple active keys')
    return hashlib.sha256(encode(['qryptpath-backup-policy-v1', policy]).encode()).hexdigest()


def _checked(policy, expected):
    if type(expected) is not str or not HEX.fullmatch(expected):
        raise ValueError('trusted policy reference required')
    if not hmac.compare_digest(reference(policy), expected):
        raise PermissionError('backup policy reference mismatch')
    return dict(epoch=policy['epoch'], keys=dict(policy['keys']))


def initialize(key):
    return dict(epoch=1, keys={key_id(key): 'active'})


def change(policy, expected, *, new_key=None, revoke=None):
    """Propose exactly one transition; trusted caller must publish via durable CAS."""
    p = _checked(policy, expected)
    if (new_key is None) == (revoke is None) or p['epoch'] == MAX_REV:
        raise ValueError('invalid key transition')
    if new_key is not None:
        kid = key_id(new_key)
        if kid in p['keys'] or len(p['keys']) >= MAX_KEYS:
            raise ValueError('key reused or history full')
        for k in p['keys']:
            if p['keys'][k] == 'active': p['keys'][k] = 'retired'
        p['keys'][kid] = 'active'
    else:
        if type(revoke) is not str or p['keys'].get(revoke) not in ('active', 'retired'):
            raise ValueError('key not revocable')
        p['keys'][revoke] = 'revoked'
    p['epoch'] += 1
    return p


def _admit(policy, expected, key, context, writing):
    p = _checked(policy, expected)
    kid = key_id(key)
    allowed = ('active',) if writing else ('active', 'retired')
    if p['keys'].get(kid) not in allowed:
        raise PermissionError('backup key not admitted')
    if type(context) is not bytes or not 1 <= len(context) <= 1024:
        raise ValueError('invalid backup context')
    # Bind the key identity and original context to both AEAD and receipt.
    return b'qryptpath-backup-key-context-v1:' + bytes.fromhex(kid) + hashlib.sha256(context).digest()


def stage_backup(policy, expected_policy, data_dir, receipt_dir, name, raw,
                 state_key, backup_key, receipt_key, context, expected):
    scoped = _admit(policy, expected_policy, backup_key, context, True)
    return stage(data_dir, receipt_dir, name, raw, state_key, backup_key, receipt_key, scoped, expected)


def finish_backup(policy, expected_policy, data_dir, receipt_dir, name,
                  state_key, backup_key, receipt_key, context, expected):
    scoped = _admit(policy, expected_policy, backup_key, context, False)
    return finish(data_dir, receipt_dir, name, state_key, backup_key, receipt_key, scoped, expected)
