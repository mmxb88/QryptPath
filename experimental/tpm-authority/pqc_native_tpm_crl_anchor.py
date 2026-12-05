"""R8.7 native authenticated simulator-anchored CRL laboratory-only transport. Trusted native library and local configuration.
No fallback, remote provisioning, retry, or hardware permanence claim.
"""
import ctypes
import ipaddress
import os
from pathlib import Path
import socket
import sqlite3
from contextlib import contextmanager
from crl_registry import LIBRARY
from tpm_native_crl_registry import NativeTPMCRLRegistry

from qryptpath.msp_remote_authority_anchor import RemoteAuthorityAnchor, RemoteAnchorServer
from qryptpath.msp_external_store import _hex
from qryptpath.msp_root_replay_witness import _receipt
from qryptpath.msp_witness_authority_ipc import WitnessStore, _read_frame, _send, DEADLINE

# Fixed immutable laboratory image path; never discover libraries on PATH.


def _load():
    lib = ctypes.CDLL(LIBRARY)
    lib.qp_open_pinned_crl.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_char_p,
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
        ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int]
    lib.qp_open_pinned_crl.restype = ctypes.c_void_p
    lib.qp_io.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_int]
    lib.qp_io.restype = ctypes.c_int
    lib.qp_close.argtypes = [ctypes.c_void_p]
    lib.qp_close.restype = None
    return lib

def _files(ca_file, cert_file, key_file, crl_file):
    return tuple(os.fsencode(Path(p).resolve(strict=True)) for p in (ca_file,cert_file,key_file,crl_file))

class _Channel:
    """Only admitted native connections expose bounded frame I/O."""
    def __init__(self,lib,raw,server,files,host,pin,crl,crl_digest):
        self._lib=lib
        raw.setblocking(False)
        digest=ctypes.create_string_buffer(bytes.fromhex(_hex(pin)))
        self._conn=lib.qp_open_pinned_crl(raw.fileno(),int(server),*files[:3],
            ctypes.create_string_buffer(crl),len(crl),ctypes.create_string_buffer(crl_digest),
            host.encode('ascii') if host is not None else None,digest,int(DEADLINE*1000))
        if not self._conn:
            raise PermissionError('strict PQ TLS admission refused')
    def settimeout(self,value):
        # Native deadline is absolute across handshake and frame I/O; cannot extend.
        if not 0<value<=DEADLINE:
            raise ValueError('invalid frame deadline')
    def _io(self,writing,buf,n):
        if not self._conn:
            raise OSError('closed PQ channel')
        result=self._lib.qp_io(self._conn,int(writing),buf,n)
        if not 0<result<=n:
            raise OSError('PQ transport failed; outcome uncertain; no retry')
        return result
    def recv(self,n):
        if not 1<=n<=4096: raise ValueError('invalid read length')
        buf=ctypes.create_string_buffer(n)
        count=self._io(False,buf,n)
        return buf.raw[:count]
    def sendall(self,data):
        if not 1<=len(data)<=4100: raise ValueError('invalid write length')
        offset=0
        while offset<len(data):
            part=data[offset:]
            buf=ctypes.create_string_buffer(part)
            offset+=self._io(True,buf,len(part))
    def close(self):
        if self._conn:
            self._lib.qp_close(self._conn)
            self._conn=None

@contextmanager
def _channel(lib,raw,server,files,host,pin,registry):
    with registry.guard(os.fsdecode(files[3]),os.fsdecode(files[0])) as (crl,digest):
        conn=_Channel(lib,raw,server,files,host,pin,crl,digest)
        try:
            yield conn
        finally:
            conn.close()

class NativeTPMCRLAuthorityAnchor(RemoteAuthorityAnchor):
    """Opt-in native transport; preserves inherited exact read/advance contract."""
    def __init__(self,identity,address,port,server_name,*,ca_file,cert_file,key_file,server_pin,crl_file,registry):
        if type(registry) is not NativeTPMCRLRegistry:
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
        self._files=_files(ca_file,cert_file,key_file,crl_file)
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

class NativeTPMCRLAnchorServer(RemoteAnchorServer):
    """Native admission precedes the unchanged inherited exact R6 dispatcher."""
    def __init__(self,store,identity,*,ca_file,cert_file,key_file,client_pin,crl_file,registry):
        if type(registry) is not NativeTPMCRLRegistry:
            raise PermissionError('persistent CRL registry required')
        self.registry=registry
        self.identity=_hex(identity)
        if type(store) is not WitnessStore or store.scopes!={self.identity}:
            raise PermissionError('dedicated exact-state store required')
        self.store=store
        self.client_pin=_hex(client_pin)
        self._files=_files(ca_file,cert_file,key_file,crl_file)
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
            except (OSError,ValueError,TypeError,EOFError):
                return False
