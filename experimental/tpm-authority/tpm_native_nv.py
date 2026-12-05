"""Separate native experimental adapter; preserves all exact-state checks."""
import subprocess
from tpm_protected_nv import ProtectedNV,ProtectedAnchor,_hex

HELPER='/opt/qryptpath/qp-native-nv'

class NativeNV(ProtectedNV):
    def _native(self,op,data=b''):
        if not self.socket.is_socket():
            raise PermissionError('simulator unavailable')
        try:
            r=subprocess.run([HELPER,op,str(self.socket)],input=self._secret+data,
                capture_output=True,timeout=5,env={'PATH':'/usr/bin:/bin','LC_ALL':'C'})
        except subprocess.TimeoutExpired as exc:
            raise OSError('NV command outcome uncertain') from exc
        if r.returncode or len(r.stdout)!=(32 if op=='read' else 0):
            raise PermissionError('native NV denied or outcome uncertain')
        return r.stdout

    def read(self):
        return self._native('read')

    def extend(self,data,*,genesis=False):
        if type(data) is not bytes or len(data)!=32:
            raise ValueError('fixed event digest required')
        self._native('genesis' if genesis else 'extend',data)

class NativeAnchor(ProtectedAnchor):
    def __init__(self,path,identity,nv):
        from pathlib import Path
        if type(nv) is not NativeNV:
            raise PermissionError('native simulator profile required')
        self.path=Path(path); self.identity=_hex(identity); self.nv=nv
        self.lock=self.path.with_suffix('.lock')
