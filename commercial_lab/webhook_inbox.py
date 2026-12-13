"""Synthetic-only Stripe-compatible signed event inbox.

Notifications are reconciliation hints, never proof of payment.
No HTTP listener, live mode, network requests or entitlement mutation.
"""
import hashlib
import hmac
import json
import re
import sqlite3
from dataclasses import dataclass
from .entitlements import token

MAX_BODY = 262144
MAX_HEADER = 2048
TOLERANCE = 300
EVENTS = {
    "customer.subscription.created": ("subscription", "sub_"),
    "customer.subscription.updated": ("subscription", "sub_"),
    "customer.subscription.deleted": ("subscription", "sub_"),
    "invoice.paid": ("invoice", "in_"),
    "invoice.payment_failed": ("invoice", "in_"),
    "payment_intent.succeeded": ("payment_intent", "pi_"),
    "payment_intent.payment_failed": ("payment_intent", "pi_"),
    "charge.refunded": ("charge", "ch_"),
    "charge.dispute.created": ("dispute", "dp_"),
    "charge.dispute.closed": ("dispute", "dp_"),
}
HEX = re.compile(r"[0-9a-f]{64}", re.ASCII)
STAMP = re.compile(r"[0-9]{1,12}", re.ASCII)

@dataclass(frozen=True)
class Hint:
    account: str
    event_id: str
    kind: str
    object_id: str
    digest: str
    received_at: int

def pairs(items):
    result = {}
    for k, v in items:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result

def reject_constant(_):
    raise ValueError("invalid JSON constant")

def verify(raw, header, secret, *, account, now):
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_BODY
            or type(header) is not str or not 1 <= len(header) <= MAX_HEADER
            or type(secret) is not bytes or not 16 <= len(secret) <= 256
            or not token(account) or not account.startswith("acct_")
            or type(now) is not int or not 0 <= now <= 999999999999):
        raise ValueError("invalid verification scope")
    timestamps, signatures = [], []
    fields = header.split(",")
    if len(fields) > 32:
        raise ValueError("signature field limit")
    for field in fields:
        k, sep, value = field.partition("=")
        if not sep or not k or not value:
            raise ValueError("invalid signature header")
        if k == "t":
            timestamps.append(value)
        elif k == "v1":
            if not HEX.fullmatch(value):
                raise ValueError("invalid signature encoding")
            signatures.append(value)
    if len(timestamps) != 1 or not STAMP.fullmatch(timestamps[0]) or not signatures:
        raise ValueError("missing or ambiguous signature")
    timestamp = int(timestamps[0])
    if abs(now - timestamp) > TOLERANCE:
        raise ValueError("signature timestamp outside tolerance")
    expected = hmac.new(secret, timestamps[0].encode("ascii") + b"." + raw,
                        hashlib.sha256).hexdigest()
    matches = [hmac.compare_digest(expected, signature) for signature in signatures]
    if not any(matches):
        raise ValueError("signature mismatch")
    try:
        event = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=reject_constant)
    except (UnicodeError, RecursionError) as exc:
        raise ValueError("invalid event encoding") from exc
    if (type(event) is not dict or event.get("object") != "event"
            or event.get("livemode") is not False
            or not token(event.get("id")) or not event["id"].startswith("evt_")
            or type(event.get("type")) is not str
            or event["type"] not in EVENTS
            or ("account" in event and event["account"] != account)
            or ("context" in event and event["context"] is not None)):
        raise ValueError("event scope or type refused")
    data = event.get("data")
    obj = data.get("object") if type(data) is dict else None
    kind, prefix = EVENTS[event["type"]]
    if (type(obj) is not dict or obj.get("object") != kind
            or not token(obj.get("id")) or not obj["id"].startswith(prefix)
            or ("livemode" in obj and obj["livemode"] is not False)):
        raise ValueError("object scope refused")
    return Hint(account, event["id"], event["type"], obj["id"],
                hashlib.sha256(raw).hexdigest(), now)

def ensure_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS inbox (
            account TEXT NOT NULL, event_id TEXT NOT NULL,
            kind TEXT NOT NULL, object_id TEXT NOT NULL,
            digest TEXT NOT NULL, received_at INTEGER NOT NULL,
            PRIMARY KEY(account,event_id)
        )""")

def receive(database, raw, header, secret, *, account, now):
    """Atomically persist a verified hint, not the raw body or secrets.

    The database must be in a trusted private directory. No filesystem
    permission provisioning or processing/reconciliation is claimed.
    """
    hint = verify(raw, header, secret, account=account, now=now)
    db = sqlite3.connect(database, timeout=5)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        ensure_schema(db)
        row = db.execute("SELECT kind,object_id,digest FROM inbox WHERE account=? AND event_id=?",
                         (hint.account,hint.event_id)).fetchone()
        if row is not None:
            if row != (hint.kind,hint.object_id,hint.digest):
                raise ValueError("conflicting event identity")
            inserted = False
        else:
            db.execute("INSERT INTO inbox VALUES(?,?,?,?,?,?)",
                       (hint.account,hint.event_id,hint.kind,hint.object_id,hint.digest,hint.received_at))
            inserted = True
        db.commit()
        return {"accepted": True, "inserted": inserted, "reconciled": False,
                "entitlement_granted": False, "laboratory_only": True}
    finally:
        db.close()
