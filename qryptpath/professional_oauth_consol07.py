"""Desktop OIDC authorization core; caller owns the loopback listener and UI."""
import base64
import hashlib
import hmac
import http.client
import json
import re
import secrets
import ssl
import threading
import time
from urllib.parse import urlencode, urlsplit, parse_qs

from .professional_session_consol06 import BoundIdentity, ProfessionalSession, _ID, _TOKEN, _object

_ROLES = {"managed-reports": {"reviewer", "operator"}, "fleet-supervision": {"msp-operator"}}
_ALIAS = re.compile(r"[A-Za-z0-9_-]{1,96}")
_CODE = re.compile(r"[A-Za-z0-9._~-]{1,2048}")


class KeycloakTLS:
    """Pinned realm and verified TLS, with no discovery redirects or proxy."""
    def __init__(self, issuer, *, cafile=None):
        u = urlsplit(issuer)
        if (u.scheme != "https" or not u.hostname or u.username is not None or
                u.password is not None or u.query or u.fragment or not
                re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*realms/[A-Za-z0-9_-]+", u.path)):
            raise ValueError("invalid realm issuer")
        self.issuer, self._url = issuer, u
        self._tls = ssl.create_default_context(cafile=cafile)
        self._tls.minimum_version = ssl.TLSVersion.TLSv1_2

    def _request(self, tail, *, fields=None, bearer=None):
        conn = http.client.HTTPSConnection(self._url.hostname, self._url.port or 443,
                                           timeout=5, context=self._tls)
        headers = {"Accept": "application/json", "Cache-Control": "no-store"}
        if fields is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if bearer is not None:
            headers["Authorization"] = "Bearer " + bearer
        try:
            conn.request("POST" if fields is not None else "GET",
                         self._url.path + "/protocol/openid-connect/" + tail,
                         urlencode(fields).encode() if fields is not None else None, headers)
            with conn.getresponse() as reply:
                if (reply.status != 200 or reply.headers.get_content_type() != "application/json"
                        or reply.headers.get("Content-Encoding", "identity") != "identity"):
                    raise ValueError("OIDC request denied")
                raw = reply.read(65537)
                if len(raw) > 65536:
                    raise ValueError("OIDC response too large")
                return json.loads(raw, object_pairs_hook=_object)
        finally:
            conn.close()

    def exchange(self, fields):
        return self._request("token", fields=fields)

    def userinfo(self, bearer):
        return self._request("userinfo", bearer=bearer)

    def jwks(self):
        return self._request("certs")


def _decode(value):
    if type(value) is not str or not re.fullmatch(r"[A-Za-z0-9_-]+", value):
        raise ValueError("bad JWT encoding")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def verify_id_token(token, jwks, issuer, client, nonce, now):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    if type(token) is not str or len(token) > 16384:
        raise ValueError("ID token size")
    head, body, sig = token.split(".")
    header = json.loads(_decode(head), object_pairs_hook=_object)
    if (header.get("alg") != "RS256" or not header.get("kid") or
            any(k in header for k in ("crit", "jku", "x5u", "jwk"))):
        raise ValueError("ID token header")
    keys = [k for k in jwks["keys"] if k.get("kid") == header["kid"]]
    if len(keys) != 1:
        raise ValueError("ambiguous JWKS key")
    key = keys[0]
    if key.get("kty") != "RSA" or key.get("alg") != "RS256" or key.get("use") != "sig":
        raise ValueError("JWKS key policy")
    n, e = (int.from_bytes(_decode(key[x]), "big") for x in ("n", "e"))
    if not 2048 <= n.bit_length() <= 4096 or e != 65537:
        raise ValueError("JWKS key size")
    rsa.RSAPublicNumbers(e, n).public_key().verify(
        _decode(sig), (head + "." + body).encode("ascii"), padding.PKCS1v15(), hashes.SHA256())
    c = json.loads(_decode(body), object_pairs_hook=_object)
    # This desktop client expects an exclusive audience and an explicit Keycloak azp.
    if (c.get("iss") != issuer or c.get("aud") not in (client, [client])
            or c.get("azp") != client or c.get("nonce") != nonce
            or any(type(c.get(x)) is not int for x in ("iat", "exp"))
            or not now - 300 <= c["iat"] <= now < c["exp"]
            or not isinstance(c.get("sub"), str) or not _ID.fullmatch(c["sub"])):
        raise ValueError("ID token claims")
    return c


class PkceAttempt:
    """One callback per browser attempt. No refresh tokens retained."""
    def __init__(self, authority, client, port, *, mono=time.monotonic, wall=time.time):
        if (type(port) is not int or not 1 <= port <= 65535
                or type(client) is not str or not _ALIAS.fullmatch(client)):
            raise ValueError("invalid desktop OAuth configuration")
        self._authority, self._client, self._port = authority, client, port
        self._redirect = f"http://127.0.0.1:{port}/oauth/callback"
        self._mono, self._wall, self._start = mono, wall, mono()
        self._lock, self._used = threading.Lock(), False
        self._state, self._nonce, self._verifier = (secrets.token_urlsafe(32) for _ in range(3))
        digest = hashlib.sha256(self._verifier.encode()).digest()
        self.authorization_url = authority.issuer + "/protocol/openid-connect/auth?" + urlencode({
            "response_type": "code", "scope": "openid", "redirect_uri": self._redirect,
            "client_id": client, "state": self._state, "nonce": self._nonce,
            "code_challenge_method": "S256",
            "code_challenge": base64.urlsafe_b64encode(digest).decode().rstrip("="),
        })

    def complete(self, target, *, peer, host, projection):
        try:
            with self._lock:
                if (self._used or not 0 <= self._mono() - self._start <= 180 or
                        peer != "127.0.0.1" or host != f"127.0.0.1:{self._port}" or
                        type(target) is not str or len(target) > 4096):
                    raise ValueError("callback boundary")
                url = urlsplit(target)
                if url.scheme or url.netloc or url.fragment or url.path != "/oauth/callback":
                    raise ValueError("callback path")
                q = parse_qs(url.query, strict_parsing=True, max_num_fields=5)
                if (not {"state", "iss"} <= q.keys() or any(len(v) != 1 for v in q.values())
                        or not hmac.compare_digest(q["state"][0], self._state)
                        or q["iss"][0] != self._authority.issuer):
                    raise ValueError("callback binding")
                verifier, nonce = self._verifier, self._nonce
                self._used, self._verifier, self._nonce = True, None, None
                if (q.keys() - {"state", "iss", "code", "session_state"} or "code" not in q or
                        not _CODE.fullmatch(q["code"][0])):
                    raise ValueError("callback refusal")
            response = self._authority.exchange({
                "grant_type": "authorization_code", "client_id": self._client,
                "redirect_uri": self._redirect, "code": q["code"][0], "code_verifier": verifier,
            })
            token, ttl = response["access_token"], response["expires_in"]
            if (response["token_type"].lower() != "bearer" or type(token) is not str
                    or not _TOKEN.fullmatch(token) or type(ttl) is not int or not 1 <= ttl <= 3600):
                raise ValueError("unexpected token response")
            claims = verify_id_token(response["id_token"], self._authority.jwks(),
                                     self._authority.issuer, self._client, nonce, int(self._wall()))
            expires = min(self._mono() + ttl,
                          self._mono() + claims["exp"] - self._wall())
            session = VerifiedProfessional(self._authority, claims["sub"], token, expires,
                                           projection, self._mono, self._wall)
            session.organizations()
            return session
        except Exception:
            raise PermissionError("Desktop login denied") from None


class VerifiedProfessional:
    """Refreshes identity and commercial authorization before every guarded action."""
    def __init__(self, authority, sub, token, deadline, projection, mono, wall):
        self._authority, self._sub, self._token = authority, sub, token
        self._deadline, self._projection, self._mono, self._wall = deadline, projection, mono, wall
        self._lock = threading.RLock()
        self._active = None

    def _memberships(self):
        if self._token is None or self._mono() >= self._deadline:
            raise PermissionError("login expired")
        info = self._authority.userinfo(self._token)
        # Explicit provisioned mapper from authoritative org assignments; not a profile attribute.
        memberships = info.get("qryptpath_organization_roles")
        if info.get("sub") != self._sub or type(memberships) is not dict or len(memberships) > 128:
            raise PermissionError("unbound organization membership")
        for org, roles in memberships.items():
            if (not _ID.fullmatch(org) or type(roles) is not list or len(roles) > 16 or
                    any(type(r) is not str or not _ALIAS.fullmatch(r) for r in roles)):
                raise PermissionError("invalid organization roles")
        if self._mono() >= self._deadline:
            raise PermissionError("login expired")
        return memberships

    def organizations(self):
        with self._lock:
            try:
                return tuple(sorted(self._memberships()))
            except Exception:
                self.logout()
                raise PermissionError("organization verification unavailable") from None

    def select(self, organization):
        with self._lock:
            if self._active is not None:
                self._active[1].revoke()
            self._active = None
            if organization not in self.organizations():
                raise PermissionError("organization not assigned")
            self._active = organization, ProfessionalSession(
                BoundIdentity(self._sub, organization), self._token,
                self._projection, mono=self._mono, wall=self._wall)

    def logout(self):
        with self._lock:
            self._token = None
            if self._active is not None:
                self._active[1].revoke()
            self._active = None

    def guard(self, feature):
        with self._lock:
            if self._active is None or feature not in _ROLES:
                raise PermissionError("operation locked")
            org, service = self._active
            try:
                if not _ROLES[feature].intersection(self._memberships().get(org, ())):
                    raise PermissionError("role not authorized")
                grant = service.guard(feature)
                if not _ROLES[feature].intersection(self._memberships().get(org, ())):
                    raise PermissionError("role revoked")
                return grant  # Commercial membership never changes this reviewer's role.
            except Exception:
                self.logout()
                raise PermissionError("operation locked") from None


def browser_login(authority, client, projection, *, open_browser=None, cancelled=None):
    """Blocking login for a Desktop worker, not the GUI thread.

    The profile is the user's configured system browser; no embedded WebView.
    Callers supply a cancellation event and marshal the returned session to UI.
    """
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import webbrowser
    result = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass  # No authorization code, issuer query or token in logs.

        def do_GET(self):
            try:
                if len(self.headers.get_all("Host", [])) != 1:
                    raise PermissionError("invalid host")
                login = attempt.complete(self.path, peer=self.client_address[0],
                                         host=self.headers["Host"], projection=projection)
                if cancelled is not None and cancelled.is_set():
                    login.logout()
                    raise PermissionError("cancelled")
                result.append(login)
            except PermissionError:
                ok = False
            else:
                ok = True
            body = (b"Connexion terminee. Vous pouvez fermer cette page. / "
                    b"Sign-in completed. You can close this page." if ok else
                    b"Connexion refusee. / Sign-in denied.")
            self.send_response(200 if ok else 403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    class BoundedHTTPServer(HTTPServer):
        def get_request(self):
            conn, address = super().get_request()
            conn.settimeout(2)
            return conn, address

    with BoundedHTTPServer(("127.0.0.1", 0), Handler) as server:
        server.timeout = 0.2
        attempt = PkceAttempt(authority, client, server.server_port)
        if (cancelled is not None and cancelled.is_set()) or not (
                open_browser or webbrowser.open)(attempt.authorization_url):
            raise PermissionError("cannot open authentication browser")
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline and not (cancelled is not None and cancelled.is_set()):
            server.handle_request()
            if result:
                if cancelled is not None and cancelled.is_set():
                    result[0].logout()
                    break
                return result[0]
            if attempt._used:
                break
    raise PermissionError("Desktop login incomplete")
