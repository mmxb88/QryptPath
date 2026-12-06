"""R9.4d opt-in native PQ TLS using recoverable CRL registry.
Simulator only. No recovery RPC, no automatic retry or fallback.
"""
import ctypes
import ipaddress
import os
from pathlib import Path
import socket
import sqlite3
from contextlib import contextmanager
from pqc_native_tpm_crl_anchor import _load,_Channel
from tpm_recoverable_crl import RecoverableCRL

from qryptpath.msp_remote_authority_anchor import RemoteAuthorityAnchor, RemoteAnchorServer
from qryptpath.msp_external_store import _hex
from qryptpath.msp_root_replay_witness import _receipt
from qryptpath.msp_witness_authority_ipc import WitnessStore, _read_frame, _send, DEADLINE

def _files(ca_file,cert_file,key_file,registry):
    ca=Path(ca_file).resolve(strict=True)
    if ca!=registry.ca:
        raise PermissionError('unexpected CA configuration')
    return tuple(os.fsencode(Path(p).resolve(strict=True)) for p in (ca,cert_file,key_file))

@contextmanager
def _channel(lib,raw,server,files,host,pin,registry):
    if Path(os.fsdecode(files[0]))!=registry.ca:
        raise PermissionError('CA configuration mismatch')
    with registry.guard() as (crl,digest):
        conn=_Channel(lib,raw,server,files,host,pin,crl,digest)
        try:
            yield conn
        finally:
            conn.close()

class RecoverableCRLAuthorityAnchor(RemoteAuthorityAnchor):
    """Opt-in native transport; preserves inherited exact read/advance contract."""
    def __init__(self,identity,address,port,server_name,*,ca_file,cert_file,key_file,server_pin,registry):
        if type(registry) is not RecoverableCRL:
            raise PermissionError('persistent CRL registry required')
        self.registry=registry
        self.identity=_hex(identity)
        self.address=str(ipaddress.ip_address(address))
        if type(port) is not int or not 1<=port<=65535:
            raise ValueError('invalid port')
        if (type(server_name) is not str or not server_name or len(server_name)>253
                or not server_name.isascii() or '\x00' in server_name or '*' in server_name):
            raise ValueError('explicit TLS DNS identity required')
        self.port=port
        self.server_name=server_name
        self.server_pin=_hex(server_pin)
        self._files=_files(ca_file,cert_file,key_file,registry)
        self._lib=_load()

    def _call(self,identity,request):
        if _hex(identity)!=self.identity:
            raise PermissionError('unexpected authority identity')
        with socket.create_connection((self.address,self.port),timeout=DEADLINE) as raw:
            raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            with _channel(self._lib,raw,False,self._files,self.server_name,self.server_pin,self.registry) as tls:
                _send(tls,dict(request,identity=identity))
                reply=_read_frame(tls)
                if (set(reply)!={'ok','identity','receipt'} or reply['ok'] is not True
                        or reply['identity']!=identity or type(reply['receipt']) is not list):
                    raise PermissionError('authority denied or outcome uncertain; no retry')
                return _receipt(tuple(reply['receipt']))

class RecoverableCRLAnchorServer(RemoteAnchorServer):
    """Native admission precedes the unchanged inherited exact R6 dispatcher."""
    def __init__(self,store,identity,*,ca_file,cert_file,key_file,client_pin,registry):
        if type(registry) is not RecoverableCRL:
            raise PermissionError('persistent CRL registry required')
        self.registry=registry
        self.identity=_hex(identity)
        if type(store) is not WitnessStore or store.scopes!={self.identity}:
            raise PermissionError('dedicated exact-state store required')
        if store.path.resolve()==registry.witness.local.path.resolve():
            raise PermissionError('separate application and CRL stores required')
        self.store=store
        self.client_pin=_hex(client_pin)
        self._files=_files(ca_file,cert_file,key_file,registry)
        self._lib=_load()

    def serve_once(self,listener):
        raw,_=listener.accept()
        with raw:
            try:
                raw.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
                with _channel(self._lib,raw,True,self._files,None,self.client_pin,self.registry) as tls:
                    try:
                        result=self._dispatch(_read_frame(tls))
                    except (OSError,ValueError,TypeError,EOFError,RecursionError,sqlite3.Error):
                        _send(tls,{'ok':False})
                        return False
                    _send(tls,{'ok':True,'identity':self.identity,'receipt':list(result)})
                    return True
            except (OSError,ValueError,TypeError,EOFError,RecursionError,sqlite3.Error):
                return False
