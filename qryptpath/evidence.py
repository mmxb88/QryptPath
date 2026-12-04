"""Explicit provenance for local, caller-supplied metadata, never attestation."""
from datetime import datetime
import hashlib
import json
import re

ID = re.compile(r'[A-Za-z0-9_.-]{1,100}', re.ASCII)
STAMP = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z', re.ASCII)


def envelope(tenant, asset, observation, observed_at=None):
    for value in (tenant, asset):
        if not isinstance(value, str) or not ID.fullmatch(value):
            raise ValueError('invalid identifier')
    if observed_at is not None:
        if not isinstance(observed_at, str) or not STAMP.fullmatch(observed_at):
            raise ValueError('expected UTC timestamp')
        datetime.fromisoformat(observed_at.replace('Z', '+00:00'))
    if not isinstance(observation, dict) or observation.get('provenance') != 'caller-supplied-unverified' or observation.get('assurance') != 'none':
        raise ValueError('expected unverified observation')
    payload = {'schema': 'qryptpath-evidence-1', 'tenant': tenant, 'asset': asset,
               'observed_at_claimed': observed_at, 'freshness': 'unknown',
               'assurance': 'none', 'provenance': 'caller-supplied-unverified',
               'observation': observation}
    raw = json.dumps(payload, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode('ascii')
    if len(raw) > 65536:
        raise ValueError('evidence too large')
    # Detached snapshot; digest identifies bytes, never proves source or trust.
    return {'payload': json.loads(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
