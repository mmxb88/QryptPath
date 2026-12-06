"""Experimental Windows SCM service composition, not an installer.

Caller must provision and verify private storage and the dedicated service
identity. No default identity, plaintext fallback, or automatic replay.
"""
from .msp_windows_scm import run_scm
from .msp_windows_overlapped import OverlappedEndpoint,Stopped
from .msp_windows_pipe import Native,sid
from .msp_windows_rpc import AuditedDispatcher
from .msp_access import AccessBroker
from .msp_service_audit import AuditJournal

class Runtime:
    def __init__(self,name,owner,client,broker,audit,*,receipt_mode=False):
        if Native().current_sid()!=sid(owner) or sid(client)==owner:
            raise PermissionError('dedicated service identity required')
        if not isinstance(broker,AccessBroker) or not isinstance(audit,AuditJournal):
            raise ValueError('encrypted broker and mandatory audit required')
        self.broker=broker
        if receipt_mode is True:
            from .msp_receipt_rpc import ReceiptDispatcher
            self.dispatcher=ReceiptDispatcher(broker,audit)
        elif receipt_mode is False:
            self.dispatcher=AuditedDispatcher(broker,audit)
        else:raise ValueError('explicit runtime mode required')
        self.endpoint=OverlappedEndpoint(name,client)
    def run(self,stop):
        while not stop.is_set():
            try:self.endpoint.exchange_once(self.dispatcher,stop=stop)
            except Stopped:
                if not stop.is_set():raise
                break
            except (TimeoutError,ValueError):
                # No replay: incomplete/oversized request or missing receipt.
                pass
            except OSError as exc:
                if getattr(exc,'winerror',None) not in (109,232,233):raise
            if self.dispatcher.failed:raise OSError('audit failure; service stopped')
    def close(self):
        try:self.endpoint.close()
        finally:self.broker.close()

def serve_scm(service_name,prepare):
    """prepare must return a Runtime built only after private ACL admission."""
    def init():
        runtime=prepare()
        if not isinstance(runtime,Runtime):raise ValueError('invalid runtime')
        return runtime
    def work(runtime,stop):runtime.run(stop)
    def cleanup(runtime):
        if runtime is not None:runtime.close()
    return run_scm(service_name,init,work,cleanup)
