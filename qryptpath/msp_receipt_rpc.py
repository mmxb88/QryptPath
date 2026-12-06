"""Opt-in receipt-enabled RPC path. No implicit schema migration or legacy recovery."""
import binascii
import secrets
from .msp_access import AccessBroker,read_binding
from .msp_save_receipts import ReceiptWorkspace
from .msp_workspace import MAX_REVISIONS
from .msp_pilot import assess
from .core import identifier,integer
from .msp_rpc_operations import OPERATIONS
from .msp_windows_rpc import AuditedDispatcher,decode_frame,encode_frame,failure
import hmac
import base64

class ReceiptDenied(PermissionError):
    pass

class ReceiptInvalid(ValueError):
    pass

class ReceiptBroker(AccessBroker):
    def __init__(self,workspace,registry,**kwargs):
        if not isinstance(workspace,ReceiptWorkspace):
            raise ValueError('receipt workspace required')
        with workspace.connection() as db:
            db.execute('SELECT correlation,audit_binding,tenant,revision,source_hash,format,lo,hi,mac FROM save_receipts_v1 LIMIT 0')
        super().__init__(workspace,registry,**kwargs)

    def save(self,token,tenant,raw,fmt,horizon,expected_revision):
        raise PermissionError('receipt context required')

    def save_receipted(self,token,tenant,raw,fmt,horizon,expected_revision,*,correlation,binding):
        with self._lock:
            try:
                identifier(tenant)
                integer(expected_revision,0,MAX_REVISIONS-1)
            except (ValueError,TypeError) as exc:
                raise ReceiptInvalid('invalid save context') from exc
            try:
                self._authorize(token,'admin' if expected_revision==0 else 'write',tenant)
            except PermissionError as exc:
                raise ReceiptDenied('authorization refused') from exc
            try:
                report=assess(raw,fmt,horizon,tenant if fmt=='csv' else None)
                if report['analysis']['tenant']!=tenant:raise ValueError('tenant mismatch')
            except (ValueError,TypeError,KeyError,OverflowError,RecursionError) as exc:
                raise ReceiptInvalid('invalid inventory') from exc
            # This broker serializes all application mutations; the database still checks the revision.
            if max((r['revision'] for r in self._workspace.history(tenant)),default=0)!=expected_revision:
                raise ReceiptInvalid('revision conflict')
            return self._workspace.save_with_receipt(tenant,raw,fmt,horizon,expected_revision,
                                                      correlation=correlation,binding=binding)

    def committed_receipt(self,correlation,binding):
        with self._lock:
            if not hmac.compare_digest(read_binding(self._workspace),self._registry.workspace_id()):
                raise ValueError('workspace registry mismatch')
            return self._workspace.receipt(correlation,binding)

def reconcile_committed(broker,audit,*,authorized=False):
    if authorized is not True or not isinstance(broker,ReceiptBroker):
        raise PermissionError('explicit receipt recovery authorization required')
    correlation,binding,head=audit.pending_receipt()
    proof=broker.committed_receipt(correlation,binding)
    if proof is None:
        raise ValueError('commit not proven; preserve pending intent')
    audit.append(correlation,'save-receipt-v1','recovered-commit',expected_head=head)
    v=audit.verify()
    if not v['valid'] or v['unresolved_intents']:
        raise ValueError('recovery verification refused')
    return proof['revision']

class ReceiptDispatcher(AuditedDispatcher):
    """Serial and opt-in. Ambiguous storage errors leave a pending intent, never a false failure."""
    def __init__(self,broker,audit):
        if not isinstance(broker,ReceiptBroker):
            raise ValueError('receipt broker required')
        super().__init__(broker,audit)

    def exchange(self,raw):
        try:
            request=decode_frame(raw)
        except Exception:
            return super().exchange(raw)
        if type(request) is not dict or request.get('operation')!='save':
            return super().exchange(raw)
        with self.lock:
            if self.failed:
                return failure('operation-refused')
            correlation=secrets.token_hex(16)
            # Shape and payload decode before creating a receipt-enabled intent.
            try:
                if set(request)!={'operation','args'}:
                    raise ValueError('invalid request')
                a=request['args']
                if type(a) is not dict or set(a)!=set(OPERATIONS['save']):
                    raise ValueError('invalid request')
                encoded=a['raw_b64']
                if type(encoded) is not str or len(encoded)>5_333_336:
                    raise ValueError('invalid inventory')
                data=base64.b64decode(encoded,validate=True)
            except (ValueError,TypeError,KeyError,binascii.Error):
                # Do not re-enter the inherited non-reentrant lock.
                try:
                    self.audit.append(correlation,'save','intent')
                    self.audit.append(correlation,'save','invalid-request')
                except Exception:
                    self.failed=True
                    return failure('operation-refused')
                return failure('invalid-request')
            try:
                self.audit.append(correlation,'save-receipt-v1','intent')
                corr,binding,head=self.audit.pending_receipt()
                if corr!=correlation:
                    raise ValueError('intent mismatch')
                try:
                    result=self.broker.save_receipted(a['token'],a['tenant'],data,a['fmt'],a['horizon'],a['expected_revision'],
                                                        correlation=corr,binding=binding)
                except ReceiptDenied:
                    self.audit.append(corr,'save-receipt-v1','permission-refused',expected_head=head)
                    return failure('permission-refused')
                except ReceiptInvalid:
                    self.audit.append(corr,'save-receipt-v1','invalid-request',expected_head=head)
                    return failure('invalid-request')
                proof=self.broker.committed_receipt(corr,binding)
                if proof is None or proof['revision']!=result:
                    raise ValueError('commit proof missing')
                response=encode_frame({'ok':True,'result':result})
                self.audit.append(corr,'save-receipt-v1','success',expected_head=head)
                return response
            except Exception:
                self.failed=True
                return failure('operation-refused')
