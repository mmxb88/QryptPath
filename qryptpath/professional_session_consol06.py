"""Fail-closed Desktop client for the verified R23 subscription projection."""
from dataclasses import dataclass
import http.client
import json
import re
import ssl
import secrets
import threading
import time

from .desktop_review_04 import Grant

_PATH = "/api/desktop/subscription"
_SCHEMA = "qryptpath-subscription-r23"
_POLICY = {
    "professional": frozenset(("managed-reports",)),
    "msp": frozenset(("managed-reports", "fleet-supervision")),
}
_ALLOWED = frozenset((
    "schema", "subject", "organization", "offer", "state", "checked_at",
    "period_start", "period_end", "cancel_at_period_end", "features",
))
_MAX_BYTES = 8192
_ID = re.compile(r"[A-Za-z0-9_-]{1,96}")
_TOKEN = re.compile(r"[A-Za-z0-9_.~-]{1,8192}")


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate field")
        result[key] = value
    return result


class HttpsProjection:
    """Direct TLS to one deployment-configured endpoint; no proxy/redirect."""
    def __init__(self, host, port=443, *, cafile=None):
        if (type(host) is not str or len(host) > 253
                or not re.fullmatch(r"[A-Za-z0-9.-]+", host)
                or type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("invalid deployment endpoint")
        self._context = ssl.create_default_context(cafile=cafile)
        self._context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._host, self._port = host, port

    def __call__(self, token):
        if type(token) is not str or not _TOKEN.fullmatch(token):
            raise PermissionError("invalid token")
        conn = http.client.HTTPSConnection(
            self._host, self._port, timeout=5, context=self._context)
        try:
            conn.request("GET", _PATH, headers={
                "Authorization": "Bearer " + token, "Accept": "application/json",
                "Cache-Control": "no-cache",
            })
            with conn.getresponse() as response:
                if (response.status != 200
                        or response.headers.get_content_type() != "application/json"
                        or response.headers.get("Content-Encoding", "identity") != "identity"):
                    raise PermissionError("professional access unavailable")
                return response.read(_MAX_BYTES + 1)
        finally:
            conn.close()


@dataclass(frozen=True, repr=False)
class BoundIdentity:
    """Only a trusted completed OAuth exchange may supply this binding."""
    subject: str
    organization: str


class ProfessionalSession:
    """Explicit authorization boundary; no cached positive or offline fallback.

    Never run guard() on the Tk event thread. Use the app's controlled worker
    at admission and immediately before commit/publication. Call revoke()
    on logout, shutdown or failed refresh; a revoked instance is never reopened.
    """
    def __init__(self, identity, token, projection, *, wall=time.time, mono=time.monotonic):
        if (type(identity) is not BoundIdentity
                or any(type(v) is not str or not _ID.fullmatch(v)
                       for v in (identity.subject, identity.organization))
                or type(token) is not str or not _TOKEN.fullmatch(token)
                or not callable(projection)):
            raise PermissionError("trusted professional identity required")
        self._identity, self._token, self._fetch = identity, token, projection
        self._wall, self._mono = wall, mono
        self._lock, self._flight = threading.Lock(), threading.Lock()
        self._revision = secrets.token_hex(16)

    def revoke(self):
        with self._lock:
            self._token = None

    def guard(self, feature):
        if feature not in {"managed-reports", "fleet-supervision"}:
            raise PermissionError("unknown professional operation")
        with self._flight:
            with self._lock:
                token = self._token
            if token is None:
                raise PermissionError("professional session locked")
            try:
                started = self._mono()
                raw = self._fetch(token)
                elapsed = self._mono() - started
                if type(raw) is not bytes or len(raw) > _MAX_BYTES or not 0 <= elapsed <= 8:
                    raise ValueError("projection bounds")
                obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_object)
                now = int(self._wall())
                if (type(obj) is not dict or obj.keys() != _ALLOWED
                        or obj["schema"] != _SCHEMA or obj["subject"] != self._identity.subject
                        or obj["organization"] != self._identity.organization
                        or obj["state"] not in ("active", "trialing")
                        or type(obj["offer"]) is not str or obj["offer"] not in _POLICY
                        or type(obj["cancel_at_period_end"]) is not bool
                        or any(type(obj[k]) is not int for k in ("checked_at", "period_start", "period_end"))
                        or not obj["period_start"] <= now < obj["period_end"]
                        or not 0 <= now - obj["checked_at"] <= 20
                        or type(obj["features"]) is not list
                        or any(type(f) is not str for f in obj["features"])
                        or len(set(obj["features"])) != len(obj["features"])
                        or not set(obj["features"]) <= _POLICY[obj["offer"]]):
                    raise ValueError("invalid or inactive projection")
            except Exception:
                self.revoke()
                raise PermissionError("professional session locked") from None
            with self._lock:
                if self._token is None:
                    raise PermissionError("professional session locked")
                if feature not in obj["features"]:
                    raise PermissionError("operation not entitled")
                # R23 provides no role claim or public epoch. Never grant admin.
                return Grant(self._identity.organization, "reviewer", self._revision)
