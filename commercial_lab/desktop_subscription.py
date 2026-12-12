"""Opt-in, read-only HTTPS API for Desktop subscription state."""
import json,sqlite3
from .external_identity import ExternalIdentity,access_token
from .local_access import LocalAccess

PATH="/api/desktop/subscription"

def create(identity,access):
    if type(identity) is not ExternalIdentity or type(access) is not LocalAccess:
        raise ValueError("trusted desktop subscription composition required")
    def app(env,start):
        def result(status,data):
            raw=json.dumps(data,separators=(",",":"),ensure_ascii=True).encode("ascii")
            start(status,[("Content-Type","application/json"),("Cache-Control","no-store"),
                          ("X-Content-Type-Options","nosniff"),("Content-Length",str(len(raw)))])
            return [raw]
        if env.get("wsgi.url_scheme")!="https":
            return result("400 Bad Request",{"reason":"https-required"})
        if env.get("PATH_INFO")!=PATH or env.get("QUERY_STRING"):
            return result("404 Not Found",{"reason":"route-refused"})
        if env.get("REQUEST_METHOD")!="GET" or env.get("CONTENT_LENGTH") not in ("",None,"0"):
            return result("405 Method Not Allowed",{"reason":"method-refused"})
        try:
            value=env.get("HTTP_AUTHORIZATION","")
            if not value.startswith("Bearer "):raise PermissionError("identity required")
            raw=access_token(value[7:])
            subject,tenant=identity.resolve(raw)
            first=access.subscription(authenticated_tenant=tenant)
            if identity.resolve(raw)!=(subject,tenant):raise PermissionError("identity changed")
            record=access.subscription(authenticated_tenant=tenant)
            if record!=first:return result("409 Conflict",{"reason":"verification-changed"})
            record.pop("generation",None)
            return result("200 OK",dict(schema="qryptpath-subscription-r23",subject=subject,organization=tenant,**record))
        except PermissionError:
            return result("403 Forbidden",{"reason":"identity-or-access-refused"})
        except (ValueError,TypeError,KeyError,OSError,sqlite3.Error):
            return result("503 Service Unavailable",{"reason":"verification-unavailable"})
    return app
