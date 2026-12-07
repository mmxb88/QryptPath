"""Trusted single-operator local client, using the same receipt dispatcher.

Not a named-pipe service or an OS security boundary. The caller must exclude
all other writers and confirm private ACLs and synthetic data.
"""
from .msp_initial_key_recovery import distinct_roots
from .msp_initial_key_custody import load
from .msp_active_portfolio_recovery import verify_receipted_state
from .msp_save_receipts import ReceiptWorkspace
from .msp_access import AccessRegistry
from .msp_service_audit import AuditJournal
from .msp_receipt_rpc import ReceiptBroker, ReceiptDispatcher
from .msp_windows_rpc import encode_frame, decode_frame
from .msp_windows_client_desktop import Client, Refused

class LocalClient(Client):
    def __init__(self,state,vault,*,offline=False,synthetic=False,private_acl_confirmed=False):
        if offline is not True or synthetic is not True or private_acl_confirmed is not True:
            raise PermissionError("explicit single-operator confirmations required")
        state,vault=distinct_roots(state,vault)
        keys=load(vault)
        verify_receipted_state(state,keys)
        w=ReceiptWorkspace(state/"workspace.db",keys[0])
        r=AccessRegistry(state/"registry.db",keys[1])
        j=AuditJournal(state/"audit.db",keys[2])
        self.broker=ReceiptBroker(w,r)
        try:self.dispatcher=ReceiptDispatcher(self.broker,j)
        except Exception:
            self.broker.close()
            raise
        self.token=None
        self.tenants={}
        self.closed=False

    def call(self,op,**args):
        if self.closed:raise Refused("local session closed")
        response=decode_frame(self.dispatcher.exchange(encode_frame(dict(operation=op,args=args))))
        if type(response) is not dict or response.get("ok") is not True or set(response)!={"ok","result"}:
            raise Refused("local request refused")
        return response["result"]

    def close(self):
        if not self.closed:
            self.closed=True
            self.token=None
            self.tenants={}
            self.broker.close()
