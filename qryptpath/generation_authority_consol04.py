"""QryptPath consolidated generation authority: private subprocess laboratory only.

No service, activation API, or production custody. Trusted provisioning keeps
the issuing key and SQLite store outside the client's restore domain.
"""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import sys
import threading
import time
from contextlib import closing
from dataclasses import asdict

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from .continuity_consol03 import Generation

TENANT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
HEX32 = re.compile(r"[0-9a-f]{64}\Z")
HEX64 = re.compile(r"[0-9a-f]{128}\Z")
HEAD = b"QryptPath-Consol03-HEAD\0"
INTENT = b"QryptPath-Consol04-INTENT\0"
RESULT = b"QryptPath-Consol04-RESULT\0"
MAX_BODY = 8192


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":")).encode()


def require(ok):
    if not ok:
        raise ValueError("generation authority request or state refused")


def matches(value, pattern):
    return type(value) is str and bool(pattern.fullmatch(value))


def check_generation(head):
    require(type(head) is dict and set(head) ==
            {"tenant", "generation", "predecessor_sha256", "payload_sha256", "schema"})
    require(matches(head["tenant"], TENANT) and
            matches(head["payload_sha256"], HEX32) and matches(head["predecessor_sha256"], HEX32))
    require(type(head["generation"]) is int and 1 <= head["generation"] < 2**63)
    require(type(head["schema"]) is int and head["schema"] in (1, 2))
    return head


def verify(key, signature, prefix, value):
    require(matches(signature, HEX64))
    Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(signature), prefix + canonical(value))


def _sign(key, prefix, value):
    return {"body": value, "signature": key.sign(prefix + canonical(value)).hex()}


def _file(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.getuid() and
            not s.st_mode & 0o077 and s.st_nlink == 1)


def _directory(root):
    require(os.name == "posix" and root.is_absolute() and root == root.resolve())
    s = root.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid == os.getuid() and not s.st_mode & 0o077)


def _connect(root):
    db = sqlite3.connect((root / "generations.sqlite3").as_uri() + "?mode=rw", uri=True, timeout=4)
    db.execute("PRAGMA synchronous=FULL")
    db.execute("PRAGMA trusted_schema=OFF")
    return db


def provision(root, tenant, genesis, writer_public_key):
    """Explicit one-time provisioning in an empty private laboratory directory."""
    root = Path(root).absolute()
    _directory(root)
    initial = check_generation(asdict(genesis))
    require(type(genesis) is Generation and initial["tenant"] == tenant and initial["generation"] == 1)
    require(type(writer_public_key) is bytes and len(writer_public_key) == 32)
    require(not list(root.iterdir()))
    key = Ed25519PrivateKey.generate()
    for name, raw in (("issuer.key", key.private_bytes_raw()), ("generations.sqlite3", b"")):
        fd = os.open(root / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
    public = key.public_key().public_bytes_raw()
    with closing(_connect(root)) as db, db:
        db.execute("CREATE TABLE policy (issuer TEXT NOT NULL, tenant TEXT PRIMARY KEY, writer TEXT NOT NULL)")
        db.execute("CREATE TABLE heads (tenant TEXT PRIMARY KEY, head TEXT NOT NULL)")
        db.execute("CREATE TABLE requests (tenant TEXT, request_id TEXT, intent TEXT NOT NULL, "
                   "outcome TEXT NOT NULL, head TEXT NOT NULL, PRIMARY KEY(tenant,request_id))")
        db.execute("INSERT INTO policy VALUES (?,?,?)", (public.hex(), tenant, writer_public_key.hex()))
        db.execute("INSERT INTO heads VALUES (?,?)", (tenant, canonical(initial).decode()))
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return public


def signed_request(writer_key, body):
    return _sign(writer_key, INTENT, body)


def serve(root, envelope, *, after_commit=None):
    """One authenticated operation; result is emitted only after the durable transaction."""
    root = Path(root).absolute()
    _directory(root)
    require(type(envelope) is dict and set(envelope) == {"body", "signature"})
    for file in ("issuer.key", "generations.sqlite3"):
        _file(root / file)
    with (root / "issuer.key").open("rb") as f:
        raw = f.read(33)
    key = Ed25519PrivateKey.from_private_bytes(raw)
    body = envelope["body"]
    require(type(body) is dict)
    op = body.get("op")
    common = {"op", "tenant", "challenge"}
    shape = {"head": common, "commit": common | {"request_id", "candidate"},
             "reconcile": common | {"request_id", "intent_sha256"}}
    require(type(op) is str and op in shape and set(body) == shape[op])
    tenant, nonce = body["tenant"], body["challenge"]
    require(matches(tenant, TENANT) and matches(nonce, HEX32))
    with closing(_connect(root)) as db, db:
        db.execute("BEGIN IMMEDIATE" if op=="commit" else "BEGIN")
        row = db.execute("SELECT issuer,writer FROM policy WHERE tenant=?", (tenant,)).fetchone()
        require(row is not None and hmac.compare_digest(row[0], key.public_key().public_bytes_raw().hex()))
        verify(bytes.fromhex(row[1]), envelope["signature"], INTENT, body)
        current_row = db.execute("SELECT head FROM heads WHERE tenant=?", (tenant,)).fetchone()
        require(current_row is not None)
        current = check_generation(json.loads(current_row[0]))
        require(current["tenant"] == tenant)
        if op != "head":
            request_id = body["request_id"]
            require(matches(request_id, HEX32))
            stored = db.execute("SELECT intent,outcome,head FROM requests WHERE tenant=? AND request_id=?",
                                (tenant, request_id)).fetchone()
            if op=="commit":
                candidate = check_generation(body["candidate"])
                require(candidate["tenant"] == tenant)
                intent = intent_digest(tenant, request_id, candidate)
                if stored is None:
                    ok = (candidate["generation"] == current["generation"] + 1
                          and candidate["predecessor_sha256"] == current["payload_sha256"]
                          and candidate["payload_sha256"] != current["payload_sha256"]
                          and candidate["schema"] >= current["schema"])
                    if ok:
                        db.execute("UPDATE heads SET head=? WHERE tenant=?",
                                   (canonical(candidate).decode(), tenant))
                        current = candidate
                    stored = (intent, "committed" if ok else "conflict", canonical(current).decode())
                    db.execute("INSERT INTO requests VALUES (?,?,?,?,?)", (tenant, request_id, *stored))
            else:
                intent = body["intent_sha256"]
                require(matches(intent, HEX32))
            if stored is not None:
                require(hmac.compare_digest(stored[0], intent))
                outcome = stored[1]
                decision = check_generation(json.loads(stored[2]))
                require(outcome in ("committed", "conflict") and decision["tenant"] == tenant)
            else:
                outcome, decision = "unknown", None
    if after_commit is not None:
        after_commit()
    if op == "head":
        return _sign(key, HEAD, {"protocol": "qryptpath-current-generation-v1",
                                 "challenge": nonce, "head": current})
    return _sign(key, RESULT, {"protocol": "qryptpath-generation-result-v1", "challenge": nonce,
                              "tenant": tenant, "request_id": request_id,
                              "intent_sha256": intent, "outcome": outcome, "decision_head": decision})


def intent_digest(tenant, request_id, candidate):
    return hashlib.sha256(INTENT + canonical([tenant, request_id, candidate])).hexdigest()


class OneUseChallenge:
    """A local, bounded challenge. Never authorizes activation by itself."""
    def __init__(self, ttl=3):
        require(type(ttl) is int and 1 <= ttl <= 10)
        self.nonce, self.deadline = secrets.token_hex(32), time.monotonic() + ttl
        self.used = False
        self._lock = threading.Lock()

    def consume(self, reply, issuer, tenant, *, request_id=None, expected_intent=None):
        with self._lock:
            require(not self.used)
            self.used = True
        require(time.monotonic() < self.deadline and type(reply) is dict and set(reply) == {"body", "signature"})
        body = reply["body"]
        require(type(body) is dict and body.get("challenge") == self.nonce)
        if request_id is None:
            require(set(body) == {"protocol", "challenge", "head"} and
                    body["protocol"] == "qryptpath-current-generation-v1" and
                    check_generation(body["head"])["tenant"] == tenant)
            verify(issuer, reply["signature"], HEAD, body)
        else:
            require(set(body) == {"protocol", "challenge", "tenant", "request_id", "intent_sha256",
                                  "outcome", "decision_head"} and
                    body["protocol"] == "qryptpath-generation-result-v1" and body["tenant"] == tenant and
                    body["request_id"] == request_id and body["intent_sha256"] == expected_intent and
                    body["outcome"] in ("committed", "conflict", "unknown"))
            decision = body["decision_head"]
            require((decision is None and body["outcome"] == "unknown") or
                    (body["outcome"] != "unknown" and check_generation(decision)["tenant"] == tenant))
            verify(issuer, reply["signature"], RESULT, body)
        return body


def _no_duplicate(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def main():
    try:
        require(len(sys.argv) == 3 and sys.argv[1] == "--lab-authority")
        data = sys.stdin.buffer.read(MAX_BODY + 1)
        require(0 < len(data) <= MAX_BODY)
        envelope = json.loads(data, object_pairs_hook=_no_duplicate)
        result = serve(Path(sys.argv[2]), envelope)
        sys.stdout.buffer.write(canonical(result) + b"\n")
        return 0
    except Exception:
        print("Lab generation authority refused; state not admitted", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
