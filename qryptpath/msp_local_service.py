"""Bounded local Unix socket RPC for trusted operator provisioning.

Only the daemon loads database keys. POSIX permissions are a deployment
requirement, not supplied by the application. No TCP listener.
"""
import base64
import binascii
import json
import os
import socket
import socketserver
import stat
import secrets
import struct
from pathlib import Path
from .__main__ import unique_pairs
from .msp_access import AccessBroker, AccessRegistry
from .msp_encrypted_workspace import EncryptedWorkspace, load_key
from .msp_service_audit import AuditJournal

MAX_FRAME=8*1024*1024
TIMEOUT=15
OPERATIONS={
    'login':('username','password'),
    'logout':('token',),
    'clients':('token',),
    'history':('token','tenant'),
    'read':('token','tenant','revision'),
    'compare':('token','tenant','before','after'),
    'save':('token','tenant','raw_b64','fmt','horizon','expected_revision'),
    'add_user':('token','username','password','role','tenant'),
    'revoke_user':('token','username'),
}


def receive_exact(stream,size):
    result=bytearray()
    while len(result)<size:
        chunk=stream.recv(min(65536,size-len(result)))
        if not chunk: raise ValueError('truncated frame')
        result.extend(chunk)
    return bytes(result)


def receive(stream):
    size=struct.unpack('!I',receive_exact(stream,4))[0]
    if not 1<=size<=MAX_FRAME: raise ValueError('invalid frame size')
    return json.loads(receive_exact(stream,size).decode('utf-8'),object_pairs_hook=unique_pairs)


def send(stream,value):
    body=json.dumps(value,ensure_ascii=True,separators=(',',':'),allow_nan=False).encode()
    if not 1<=len(body)<=MAX_FRAME: raise ValueError('response exceeds limit')
    stream.sendall(struct.pack('!I',len(body))+body)


def dispatch(broker,request):
    if type(request) is not dict or set(request)!= {'operation','args'}:
        raise ValueError('invalid request')
    op=request['operation']
    args=request['args']
    if type(op) is not str or op not in OPERATIONS or type(args) is not dict or set(args)!=set(OPERATIONS[op]):
        raise ValueError('invalid operation')
    if op=='save':
        encoded=args['raw_b64']
        if type(encoded) is not str or len(encoded)>5_333_336:
            raise ValueError('invalid inventory')
        raw=base64.b64decode(encoded,validate=True)
        return broker.save(args['token'],args['tenant'],raw,args['fmt'],args['horizon'],args['expected_revision'])
    # Exact allowlist, not arbitrary method dispatch.
    handlers={'login':broker.login,'logout':broker.logout,'clients':broker.clients,
              'history':broker.history,'read':broker.read,'compare':broker.compare,
              'add_user':broker.add_user,'revoke_user':broker.revoke_user}
    return handlers[op](**args)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(TIMEOUT)
        journal=self.server.audit
        if self.server.audit_failed:
            self.reply('operation-refused')
            return
        correlation=secrets.token_hex(16)
        operation='invalid'
        request=None
        error=None
        try:
            request=receive(self.request)
            if type(request) is dict and type(request.get('operation')) is str and request['operation'] in OPERATIONS:
                operation=request['operation']
        except (ValueError,TypeError,KeyError,OverflowError,RecursionError,binascii.Error):
            error='invalid-request'
        except (OSError,EOFError):
            error='connection-refused'
        except Exception:
            error='operation-refused'
        if journal is not None:
            try:journal.append(correlation,operation,'intent')
            except Exception:
                self.server.audit_failed=True
                self.reply('operation-refused')
                return
        result=None
        if error is None:
            try:result=dispatch(self.server.broker,request)
            except PermissionError:error='permission-refused'
            except (ValueError,TypeError,KeyError,OverflowError,RecursionError,binascii.Error):error='invalid-request'
            except (OSError,EOFError):error='connection-refused'
            except Exception:error='operation-refused'
        if journal is not None:
            try:journal.append(correlation,operation,error or 'success')
            except Exception:
                self.server.audit_failed=True
                self.reply('operation-refused')
                return
        try:
            send(self.request,{'ok':True,'result':result} if error is None else {'ok':False,'error':error})
        except (OSError,ValueError):pass

    def reply(self,code):
        try:send(self.request,{'ok':False,'error':code})
        except (OSError,ValueError):pass


class LocalService(socketserver.UnixStreamServer):
    """Serial bounded service; no concurrency or public networking."""
    def __init__(self,path,broker,*,mode=0o660,audit=None):
        if os.name!='posix':raise ValueError('POSIX service required')
        if mode not in (0o600,0o660):raise ValueError('unsupported socket permissions')
        path=Path(path).absolute()
        if path.exists() or path.is_symlink():raise FileExistsError('socket path occupied')
        parent=path.parent
        if parent.is_symlink() or not parent.is_dir():raise ValueError('private socket directory required')
        info=parent.stat()
        if info.st_uid!=os.geteuid() or info.st_mode & 0o022:raise ValueError('service-owned non-writable socket directory required')
        self.path=path
        self.broker=broker
        self.audit=audit
        self.audit_failed=False
        if audit is not None:
            verified=audit.verify()
            if not verified['valid'] or verified['unresolved_intents']:raise ValueError('audit admission refused')
        self.socket_identity=None
        super().__init__(str(path),Handler,bind_and_activate=False)
        try:
            old=os.umask(0o177)
            try:self.server_bind()
            finally:os.umask(old)
            info=path.lstat()
            self.socket_identity=(info.st_dev,info.st_ino)
            os.chmod(path,mode)
            self.server_activate()
        except BaseException:
            self.server_close()
            raise

    def server_close(self):
        super().server_close()
        if self.socket_identity is not None:
            try:
                info=self.path.lstat()
                if stat.S_ISSOCK(info.st_mode) and (info.st_dev,info.st_ino)==self.socket_identity:
                    self.path.unlink()
            except FileNotFoundError:pass
            self.socket_identity=None


def request(path,operation,**args):
    """One RPC per connection. Client only receives response data, never keys."""
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as stream:
        stream.settimeout(TIMEOUT)
        stream.connect(str(path))
        send(stream,{'operation':operation,'args':args})
        return receive(stream)


def main(argv=None):
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('socket','workspace','workspace-key','registry','registry-key'):
        p.add_argument('--'+name,required=True,type=Path)
    p.add_argument('--audit',type=Path,required=True)
    p.add_argument('--audit-key',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        w=EncryptedWorkspace(a.workspace,load_key(a.workspace_key))
        r=AccessRegistry(a.registry,load_key(a.registry_key))
        audit=AuditJournal(a.audit,load_key(a.audit_key))
        broker=AccessBroker(w,r)
        try:
            with LocalService(a.socket,broker,audit=audit) as service:service.serve_forever()
        finally:broker.close()
    except KeyboardInterrupt:return 0
    except (OSError,ValueError):return 2
    return 0


if __name__=='__main__':raise SystemExit(main())
