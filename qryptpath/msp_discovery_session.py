"""Bounded local read-only discovery and in-memory comparison for the desktop.

Explicit operator consent; no elevation, policy bypass, network or RPC.
"""
import os,sys,subprocess
from pathlib import Path
from .msp_certificate_review import review_queue,compare_queues,MAX_BYTES

def observe(location,store,*,authorized=False):
    if authorized is not True:raise ValueError('explicit read-only consent required')
    if location not in ('CurrentUser','LocalMachine') or store not in ('My','CA','Root'):raise ValueError('unsupported scope')
    if sys.platform!='win32':raise OSError('Windows required')
    root=Path(os.environ['SystemRoot'])
    exe=root/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    base=Path(sys._MEIPASS) if getattr(sys,'frozen',False) else Path(__file__).resolve().parents[1]
    script=base/'collectors'/'msp_windows_certificates_v2.ps1'
    if not root.is_absolute() or not exe.is_file() or not script.is_file():raise OSError('trusted collector missing')
    r=subprocess.run([str(exe),'-NoLogo','-NoProfile','-NonInteractive','-File',str(script),'-Location',location,'-Store',store,'-AuthorizeReadOnly'],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,shell=False,timeout=25,check=False)
    if r.returncode or len(r.stdout)>MAX_BYTES:raise ValueError('collection refused')
    q=review_queue(r.stdout)
    if (q['location'],q['store'])!=(location,store):raise ValueError('scope mismatch')
    return r.stdout

class DiscoverySession:
    def __init__(self,collector=observe):
        self.collector=collector
        self.raw=None
    def clear(self):
        self.raw=None
    def collect(self,location,store,*,authorized=False):
        if authorized is not True:raise ValueError('explicit consent required')
        raw=self.collector(location,store,authorized=True)
        q=review_queue(raw)
        if (q['location'],q['store'])!=(location,store):raise ValueError('scope mismatch')
        delta=None
        if self.raw is not None:
            old=review_queue(self.raw)
            if (old['location'],old['store'])==(location,store):delta=compare_queues(self.raw,raw)
        self.raw=raw
        return q,delta
