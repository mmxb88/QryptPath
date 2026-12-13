"""Durable synthetic reconciliation state, not a Stripe integration.

All calls are internal to a trusted test worker. The private SQLite database
is shared with webhook_inbox. Verified subscription events with a unique server binding invalidate that tenant.
Other accepted notifications fence the account. No event grants access.
No rollback resistance against a privileged database writer is claimed.
"""
import json
import sqlite3
from contextlib import contextmanager
from dataclasses import asdict, fields
from .entitlements import Binding, Evidence, decide, token

@contextmanager
def transaction(database):
    db = sqlite3.connect(database, timeout=5)
    try:
        db.execute("PRAGMA synchronous=FULL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS reconciliation (
            account TEXT NOT NULL, tenant TEXT NOT NULL, customer TEXT NOT NULL,
            subscription TEXT NOT NULL, price TEXT NOT NULL,
            generation INTEGER NOT NULL, started INTEGER NOT NULL,
            inbox_count INTEGER NOT NULL, evidence TEXT,
            PRIMARY KEY(account,tenant),
            UNIQUE(account,customer), UNIQUE(account,subscription)
        )""")
        yield db
        db.commit()
    finally:
        db.close()

def count_inbox(db, account, tenant):
    names={row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name IN ('inbox','inbox_scope_r24')")}
    if "inbox" not in names:
        return 0
    if "inbox_scope_r24" not in names:
        return db.execute("SELECT COUNT(*) FROM inbox WHERE account=?", (account,)).fetchone()[0]
    # Rows inserted before the migration or without a unique target are global.
    return db.execute("""SELECT COUNT(*) FROM inbox i LEFT JOIN inbox_scope_r24 s
        ON i.account=s.account AND i.event_id=s.event_id
        WHERE i.account=? AND (s.tenant IS NULL OR s.tenant=?)""",(account,tenant)).fetchone()[0]

def scope(binding, now):
    if type(binding) is not Binding or not all(token(getattr(binding,f.name)) for f in fields(Binding)):
        raise ValueError("invalid binding")
    if not binding.account.startswith("acct_") or not binding.customer.startswith("cus_") or not binding.subscription.startswith("sub_") or not binding.price.startswith("price_"):
        raise ValueError("invalid binding identifiers")
    if type(now) is not int or not 0 <= now <= 999999999999:
        raise ValueError("invalid time")
    return (binding.account,binding.tenant)

def load(db, key):
    return db.execute("SELECT customer,subscription,price,generation,started,inbox_count,evidence FROM reconciliation WHERE account=? AND tenant=?",key).fetchone()

def same_binding(row,binding):
    return row[:3] == (binding.customer,binding.subscription,binding.price)

def begin(database,binding,*,now):
    """Invalidate earlier evidence before an independent provider fetch."""
    key=scope(binding,now)
    with transaction(database) as db:
        row=load(db,key)
        count=count_inbox(db,binding.account,binding.tenant)
        if row is None:
            generation=1
            db.execute("INSERT INTO reconciliation VALUES(?,?,?,?,?,?,?,?,NULL)",
                       (*key,binding.customer,binding.subscription,binding.price,generation,now,count))
        else:
            if not same_binding(row,binding) or now<row[4] or count<row[5]:
                raise ValueError("binding, clock or inbox regression")
            generation=row[3]+1
            db.execute("UPDATE reconciliation SET generation=?,started=?,inbox_count=?,evidence=NULL WHERE account=? AND tenant=?",
                       (generation,now,count,*key))
    return generation

def ensure_references(db):
    db.execute("""CREATE TABLE IF NOT EXISTS stripe_reference_r26 (
        account TEXT NOT NULL, object_id TEXT NOT NULL, tenant TEXT,
        customer TEXT NOT NULL, subscription TEXT NOT NULL, verified_at INTEGER NOT NULL,
        PRIMARY KEY(account,object_id))""")


def record_references(db,binding,refs,now):
    if type(refs) is not tuple or len(refs)!=3 or any(
            not token(v) or not v.startswith(prefix) for v,prefix in zip(refs,("in_","pi_","ch_"))):
        raise ValueError("invalid authenticated provider references")
    ensure_references(db)
    current=(binding.tenant,binding.customer,binding.subscription)
    conflicts=False
    for ident in refs:
        old=db.execute("SELECT tenant,customer,subscription FROM stripe_reference_r26 WHERE account=? AND object_id=?",
                       (binding.account,ident)).fetchone()
        if old is not None and old!=current:
            conflicts=True
            db.execute("UPDATE stripe_reference_r26 SET tenant=NULL WHERE account=? AND object_id=?",
                       (binding.account,ident))
            db.execute("UPDATE reconciliation SET evidence=NULL,generation=generation+1 WHERE account=? AND tenant IN (?,?)",
                       (binding.account,binding.tenant,old[0]))
    if conflicts:
        return False
    db.executemany("INSERT INTO stripe_reference_r26 VALUES(?,?,?,?,?,?) ON CONFLICT(account,object_id) "
                   "DO UPDATE SET verified_at=excluded.verified_at",
                   [(binding.account,ident,*current,now) for ident in refs])
    return True


def finish(database,binding,generation,evidence,*,now,provider_refs=None):
    """Commit one observation only to the generation that initiated it."""
    key=scope(binding,now)
    if type(generation) is not int or generation<1 or type(evidence) is not Evidence:
        raise ValueError("invalid reconciliation")
    if any(getattr(evidence,f.name)!=getattr(binding,f.name) for f in fields(Binding)):
        raise ValueError("evidence binding mismatch")
    if evidence.livemode is not False or type(evidence.reconciled_at) is not int or type(evidence.status) is not str:
        raise ValueError("invalid evidence scope")
    if type(evidence.quantity) is not int or any(type(t) is not int for t in (evidence.period_start,evidence.period_end)):
        raise ValueError("invalid evidence numeric fields")
    if any(type(v) is not bool for v in (evidence.paid,evidence.refunded,evidence.disputed,evidence.cancel_at_period_end)):
        raise ValueError("unknown payment evidence")
    with transaction(database) as db:
        row=load(db,key)
        if (row is None or not same_binding(row,binding) or row[3]!=generation or row[6] is not None
                or not row[4]<=evidence.reconciled_at<=now
                or count_inbox(db,binding.account,binding.tenant)!=row[5]):
            raise ValueError("stale or superseded reconciliation")
        if provider_refs is not None and not record_references(db,binding,provider_refs,evidence.reconciled_at):
            return {"committed":False,"laboratory_only":True}
        db.execute("UPDATE reconciliation SET evidence=? WHERE account=? AND tenant=?",
                   (json.dumps(asdict(evidence),sort_keys=True,separators=(",",":")),*key))
    return {"committed":True,"laboratory_only":True}


def invalidate_account(database, *, account):
    """Clear grants and fence in-flight generations for the test account.

    Retain bindings, event count and clock history. The caller must own the
    exclusive service lifecycle. No provider requests or billing changes.
    """
    if not token(account) or not account.startswith("acct_"):
        raise ValueError("invalid invalidation account")
    with transaction(database) as db:
        result = db.execute("UPDATE reconciliation SET generation=generation+1,evidence=NULL WHERE account=?",
                            (account,))
        return result.rowcount

def authorize_in_transaction(db,binding,*,account,prices,tenant,service,now):
    """Inspect current evidence using the transaction that will commit the write."""
    if not db.in_transaction:
        raise ValueError("transaction required")
    def deny(reason):
        return {"allowed":False,"tier":None,"reason":reason,"laboratory_only":True}
    key=scope(binding,now)
    if account!=binding.account or tenant!=binding.tenant:
        return deny("binding-mismatch")
    row=load(db,key)
    if row is None or not same_binding(row,binding) or row[6] is None:
        return deny("reconciliation-required")
    if count_inbox(db,binding.account,binding.tenant)!=row[5] or now<row[4]:
        return deny("reconciliation-required")
    evidence=Evidence(**json.loads(row[6]))
    result=decide(binding,evidence,account=account,prices=prices,tenant=tenant,service=service,now=now)
    if result["allowed"] is True: result["generation"]=row[3]
    return result

def authorize(database,binding,*,account,prices,tenant,service,now):
    """Reevaluate stored evidence and coverage on every service decision."""
    with transaction(database) as db:
        result=authorize_in_transaction(db,binding,account=account,prices=prices,
            tenant=tenant,service=service,now=now)
    result.pop("generation",None)
    return result

def install_colocated_fence(database):
    """Persist the unique trusted tenant scope with the verified inbox row.

    The event's signed subscription ID is only a selector. The server's own
    binding chooses the tenant. Invoices, charges, disputes, and unmapped
    subscriptions fail closed at account scope, not from client metadata.
    """
    from .webhook_inbox import ensure_schema
    legacy=("CREATE TRIGGER msp_inbox_invalidate_r22 AFTER INSERT ON inbox "
            "BEGIN UPDATE reconciliation SET generation=generation+1,evidence=NULL "
            "WHERE account=NEW.account; END")
    prior=("CREATE TRIGGER msp_inbox_invalidate_r24 AFTER INSERT ON inbox BEGIN "
         "INSERT INTO inbox_scope_r24(account,event_id,tenant) "
         "SELECT NEW.account,NEW.event_id,tenant FROM reconciliation "
         "WHERE account=NEW.account AND subscription=NEW.object_id AND "
         "NEW.kind IN ('customer.subscription.created','customer.subscription.updated','customer.subscription.deleted'); "
         "UPDATE reconciliation SET generation=generation+1,evidence=NULL WHERE account=NEW.account "
         "AND (NOT EXISTS(SELECT 1 FROM inbox_scope_r24 WHERE account=NEW.account AND event_id=NEW.event_id) "
         "OR tenant=(SELECT tenant FROM inbox_scope_r24 WHERE account=NEW.account AND event_id=NEW.event_id)); END")
    ddl=prior.replace("msp_inbox_invalidate_r24","msp_inbox_invalidate_r26").replace(
        "NEW.kind IN ('customer.subscription.created','customer.subscription.updated','customer.subscription.deleted'); ",
        "NEW.kind IN ('customer.subscription.created','customer.subscription.updated','customer.subscription.deleted') "
        "UNION ALL SELECT NEW.account,NEW.event_id,r.tenant FROM stripe_reference_r26 r "
        "JOIN reconciliation b ON r.account=b.account AND r.tenant=b.tenant "
        "AND r.customer=b.customer AND r.subscription=b.subscription WHERE r.account=NEW.account "
        "AND r.object_id=NEW.object_id AND ("
        "(NEW.kind IN ('invoice.paid','invoice.payment_failed') AND substr(r.object_id,1,3)='in_') OR "
        "(NEW.kind IN ('payment_intent.succeeded','payment_intent.payment_failed') AND substr(r.object_id,1,3)='pi_') OR "
        "(NEW.kind='charge.refunded' AND substr(r.object_id,1,3)='ch_')); ")
    if ddl==prior or "UNION ALL" not in ddl:
        raise ValueError("scope matcher unavailable")
    with transaction(database) as db:
        ensure_schema(db)
        ensure_references(db)
        db.execute("""CREATE TABLE IF NOT EXISTS inbox_scope_r24 (
            account TEXT NOT NULL, event_id TEXT NOT NULL, tenant TEXT NOT NULL,
            PRIMARY KEY(account,event_id))""")
        row=db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='msp_inbox_invalidate_r22'").fetchone()
        if row is not None:
            if row[0]!=legacy:
                raise ValueError("unexpected legacy invalidation trigger")
            db.execute("DROP TRIGGER msp_inbox_invalidate_r22")
        row=db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='msp_inbox_invalidate_r24'").fetchone()
        if row is not None:
            if row[0]!=prior:
                raise ValueError("unexpected prior scope trigger")
            db.execute("DROP TRIGGER msp_inbox_invalidate_r24")
        row=db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='msp_inbox_invalidate_r26'").fetchone()
        if row is None:
            db.execute(ddl)
        elif row[0]!=ddl:
            raise ValueError("unexpected scoped invalidation trigger")
