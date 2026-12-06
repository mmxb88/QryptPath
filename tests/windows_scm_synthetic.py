"""Synthetic SCM process; no customer data, database, keys or network."""
import sys
from pathlib import Path
# Explicit immutable lab source directory, even with isolated Python.
sys.path.insert(0,str(Path(__file__).resolve().parent))
from qryptpath.msp_windows_scm import run_scm

def prepare():
    return object()

def work(resource,stop):
    if resource is None:raise ValueError('missing resource')
    stop.wait()

def cleanup(resource):
    if resource is None:raise ValueError('missing resource')

if __name__=='__main__':
    if len(sys.argv)!=2:raise SystemExit(2)
    raise SystemExit(run_scm(sys.argv[1],prepare,work,cleanup))
