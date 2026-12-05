"""R6.4: authenticated remote exact-state anchor transport candidate.

TLS 1.3 mutual certificate verification, pinned peer certificates, fixed
authority identity and endpoint, one bounded canonical request per connection.
No listener is created here; a trusted operator supplies it. No automatic
retry, certificate discovery, remote enrollment or reset. The server's
storage is still rollbackable; independent hosting and permanence are not
established by this transport.
"""
import hashlib
import hmac
import ipaddress
import socket
import sqlite3
import ssl

from .msp_authority_state_anchor import AuthorityAnchor
from .msp_external_store import _hex
from .msp_root_replay_witness import _receipt
from .msp_sqlite import MAX_REV
from .msp_witness_authority_ipc import WitnessStore, _read_frame, _send, DEADLINE


def _tls_context(role, ca_file, cert_file, key_file):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT if role=='client' else ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version=ssl.TLSVersion.TLSv1_3
    context.maximum_version=ssl.TLSVersion.TLSv1_3
    context.verify_mode=ssl.CERT_REQUIRED
    if role=='client':
        context.check_hostname=True
    context.load_verify_locations(cafile=ca_file)
    context.load_cert_chain(certfile=cert_file,keyfile=key_file)
    context.options|=ssl.OP_NO_TICKET
    if role=='server':
        context.num_tickets=0
    return context


def _pin(tls,expected):
    cert=tls.getpeercert(binary_form=True)
    if not cert or not hmac.compare_digest(hashlib.sha256(cert).hexdigest(),expected):
        raise PermissionError('unexpected peer certificate')


class RemoteAuthorityAnchor(AuthorityAnchor):
    """Explicitly configured client; no retry on an uncertain transition."""

    def __init__(self,identity,address,port,server_name,*,ca_file,cert_file,key_file,server_pin):
        self.identity=_hex(identity)
        self.address=str(ipaddress.ip_address(address))
        if type(port) is not int or not 1<=port<=65535:
            raise ValueError('invalid port')
        if type(server_name) is not str or not server_name or len(server_name)>253:
            raise ValueError('configured TLS server identity required')
        self.port=port
        self.server_name=server_name
        self.server_pin=_hex(server_pin)
        self.context=_tls_context('client',ca_file,cert_file,key_file)

    def _call(self,identity,request):
        if _hex(identity)!=self.identity:
            raise PermissionError('unexpected authority identity')
        with socket.create_connection((self.address,self.port),timeout=DEADLINE) as raw:
            raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            with self.context.wrap_socket(raw,server_hostname=self.server_name) as tls:
                _pin(tls,self.server_pin)
                _send(tls,dict(request,identity=identity))
                reply=_read_frame(tls)
                if (set(reply)!={'ok','identity','receipt'} or reply['ok'] is not True
                        or reply['identity']!=identity or type(reply['receipt']) is not list):
                    raise PermissionError('authority denied or outcome uncertain; no retry')
                return _receipt(tuple(reply['receipt']))

    def read(self,identity):
        return self._call(identity,{'op':'read'})

    def advance(self,identity,expected,digest):
        expected=_receipt(expected); _hex(digest)
        if expected[0]==MAX_REV or digest==expected[1]:
            raise PermissionError('invalid successor')
        result=self._call(identity,{'op':'advance','expected':list(expected),'digest':digest})
        if result!=(expected[0]+1,digest):
            raise PermissionError('unexpected successor; no retry')
        return result


class RemoteAnchorServer:
    """One preprovisioned identity and authorized certificate, no admin RPC."""

    def __init__(self,store,identity,*,ca_file,cert_file,key_file,client_pin):
        self.identity=_hex(identity)
        if type(store) is not WitnessStore or store.scopes!={self.identity}:
            raise PermissionError('dedicated exact-state store required')
        self.store=store
        self.client_pin=_hex(client_pin)
        self.context=_tls_context('server',ca_file,cert_file,key_file)

    def _dispatch(self,request):
        if _hex(request.get('identity'))!=self.identity:
            raise PermissionError('unknown authority identity')
        if request.get('op')=='read' and set(request)=={'op','identity'}:
            return self.store.read(self.identity)
        if request.get('op')=='advance' and set(request)=={'op','identity','expected','digest'}:
            if type(request['expected']) is not list:
                raise ValueError('invalid expected receipt')
            return self.store.advance(self.identity,_receipt(tuple(request['expected'])),
                                      _hex(request['digest']))
        raise PermissionError('operation denied')

    def serve_once(self,listener):
        raw,_=listener.accept()
        with raw:
            raw.settimeout(DEADLINE)
            try:
                raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                with self.context.wrap_socket(raw,server_side=True) as tls:
                    _pin(tls,self.client_pin)
                    try:
                        result=self._dispatch(_read_frame(tls))
                    except (OSError,ValueError,TypeError,EOFError,RecursionError,sqlite3.Error):
                        _send(tls,{'ok':False})
                        return False
                    # Durable store transaction completed before response.
                    _send(tls,{'ok':True,'identity':self.identity,'receipt':list(result)})
                    return True
            except (OSError,ValueError,TypeError,EOFError):
                return False
