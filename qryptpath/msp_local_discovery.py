"""Explicit local Windows certificate collection; no elevation or policy bypass."""
import os
import subprocess
import sys
from pathlib import Path
from .msp_cert_inventory import assess_store, MAX_BYTES


def collect_windows(location, store):
    if location not in ('CurrentUser','LocalMachine') or store not in ('My','CA','Root'):
        raise ValueError('unsupported certificate store')
    if sys.platform != 'win32':
        raise OSError('Windows required')
    root=Path(os.environ['SystemRoot'])
    executable=root/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    script=Path(__file__).resolve().parents[1]/'collectors'/'msp_windows_inventory.ps1'
    if not root.is_absolute() or not executable.is_file() or not script.is_file():
        raise OSError('trusted local collector missing')
    result=subprocess.run([str(executable),'-NoLogo','-NoProfile','-NonInteractive',
                           '-File',str(script),'-Location',location,'-Store',store],
                          stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                          shell=False,timeout=20,check=False)
    if result.returncode or len(result.stdout)>MAX_BYTES:
        raise ValueError('collection failed')
    report=assess_store(result.stdout)
    if (report['location'],report['store'])!=(location,store):
        raise ValueError('collection scope mismatch')
    return report
