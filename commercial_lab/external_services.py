"""External identity to paid service bridge, no public endpoint or login.

Use live introspection before and after every operation. Never exchange
external tokens for a long-lived local session, persist them or accept
client-supplied tenant identifiers. Trusted data sources only.
"""
from .external_identity import ExternalIdentity
from .local_access import LocalAccess
from .managed_report import report
from .fleet_supervision import fleet
from .msp_portfolio import DurableDelegations,portfolio

class ExternalServices:
    def __init__(self,identity,access,*,clock,report_source,fleet_source,roster_source,delegations):
        if (type(identity) is not ExternalIdentity or type(access) is not LocalAccess
                or type(delegations) is not DurableDelegations
                or delegations.account!=access.account
                or not all(callable(f) for f in (clock,report_source,fleet_source,roster_source))):
            raise ValueError("invalid external service scope")
        self._identity=identity
        self._access=access
        self._clock=clock
        self._report=report_source
        self._fleet=fleet_source
        self._roster=roster_source
        self._delegations=delegations

    def _run(self,raw,service,operation):
        principal=self._identity.resolve(raw)
        tenant=principal[1]
        def check():
            if self._access.check(authenticated_tenant=tenant,service=service)["allowed"] is not True:
                raise PermissionError("customer entitlement unavailable")
        check()
        result=operation(tenant)
        if self._identity.resolve(raw)!=principal:
            raise PermissionError("external principal changed")
        check()
        return result

    def managed_report(self,raw):
        return self._run(raw,"managed-reports",lambda tenant:report(self._access,
            authenticated_tenant=tenant,source=self._report,clock=self._clock))

    def own_fleet(self,raw):
        return self._run(raw,"fleet-supervision",lambda tenant:fleet(self._access,
            authenticated_tenant=tenant,expected_machines=self._roster(tenant),
            source=self._fleet,clock=self._clock,authorized=True))

    def delegated_fleet(self,raw,*,owners):
        return self._run(raw,"fleet-supervision",lambda tenant:portfolio(self._access,
            self._delegations,authenticated_msp=tenant,owners=owners,
            source=self._fleet,clock=self._clock,authorized=True))
