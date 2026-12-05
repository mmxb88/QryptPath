"""In-process tenant authorization boundary; identity must be authenticated upstream."""
from copy import deepcopy
from threading import RLock
from .core import identifier, integer, plan


class Portfolio:
    def __init__(self, grants):
        self._lock = RLock()
        self._grants = {}
        self._rows = {}
        for principal, tenant, role in grants:
            key = (identifier(principal), identifier(tenant))
            if key in self._grants or role not in ('viewer', 'editor'):
                raise ValueError('invalid grant')
            self._grants[key] = role

    def _require(self, principal, tenant, write=False):
        role = self._grants.get((identifier(principal), identifier(tenant)))
        if role is None or (write and role != 'editor'):
            raise PermissionError('access denied')

    def tenants(self, principal):
        principal = identifier(principal)
        return sorted(t for p, t in self._grants if p == principal)

    def put(self, principal, tenant, document, expected_revision):
        with self._lock:
            self._require(principal, tenant, write=True)
            integer(expected_revision, 0, 2**63-2)
            doc = deepcopy(document)
            if not isinstance(doc, dict) or doc.get('tenant') != tenant:
                raise ValueError('tenant scope mismatch')
            plan(doc, [60, 120])  # validate schema and dependency graph before mutation
            current, _ = self._rows.get(tenant, (0, None))
            if current != expected_revision:
                raise ValueError('revision conflict')
            self._rows[tenant] = (current+1, doc)
            return current+1

    def read(self, principal, tenant):
        with self._lock:
            self._require(principal, tenant)
            revision, doc = self._rows.get(tenant, (0, None))
            return dict(tenant=tenant, revision=revision, document=deepcopy(doc))

    def assess(self, principal, tenant, horizon):
        record = self.read(principal, tenant)
        if record['document'] is None:
            raise ValueError('inventory missing')
        return dict(tenant=tenant, revision=record['revision'],
                    analysis=plan(record['document'], horizon), migration_ready=False,
                    production_evidence_verified=False)
