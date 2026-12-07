"""Explicit active receipt service composition. No legacy journal fallback."""
from .msp_windows_service import Runtime
from .msp_windows_pipe import Native,sid
from .msp_windows_overlapped import OverlappedEndpoint
from .msp_audit_activation import ActiveJournal
from .msp_receipt_rpc import ReceiptBroker,ReceiptDispatcher,reconcile_committed

class ActiveReceiptRuntime(Runtime):
    def __init__(self,name,owner,client,broker,audit,*,recover=False):
        if Native().current_sid()!=sid(owner) or sid(client)==owner:
            raise PermissionError('dedicated service identity required')
        if not isinstance(broker,ReceiptBroker) or type(audit) is not ActiveJournal:
            raise ValueError('active receipt journal required')
        if type(recover) is not bool:
            raise ValueError('explicit recovery policy required')
        verified=audit.verify()
        if verified.get('valid') is not True or verified.get('activated') is not True:
            raise ValueError('active audit admission refused')
        if verified['unresolved_intents']:
            if not recover:
                raise ValueError('explicit recovery required before endpoint creation')
            reconcile_committed(broker,audit,authorized=True)
        self.broker=broker
        self.dispatcher=ReceiptDispatcher(broker,audit)
        self.endpoint=OverlappedEndpoint(name,client)
