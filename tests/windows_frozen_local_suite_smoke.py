"""Smoke the actual frozen entry point on a disposable Windows runner."""
import ctypes
from ctypes import wintypes
import subprocess
import sys
import time

def main(exe):
    subprocess.run([exe,"--help"],check=True,timeout=30)
    denied=subprocess.run([exe],capture_output=True,timeout=30)
    if denied.returncode!=2:raise ValueError("synthetic-only flag required")
    user=ctypes.WinDLL("user32.dll",use_last_error=True,winmode=0x800)
    user.FindWindowW.argtypes=[wintypes.LPCWSTR,wintypes.LPCWSTR]
    user.FindWindowW.restype=wintypes.HWND
    user.GetWindowThreadProcessId.argtypes=[wintypes.HWND,ctypes.POINTER(wintypes.DWORD)]
    user.GetWindowThreadProcessId.restype=wintypes.DWORD
    user.PostMessageW.argtypes=[wintypes.HWND,wintypes.UINT,wintypes.WPARAM,wintypes.LPARAM]
    user.PostMessageW.restype=wintypes.BOOL
    p=subprocess.Popen([exe,"--synthetic-only"])
    try:
        deadline=time.monotonic()+30
        while time.monotonic()<deadline:
            if p.poll() is not None:raise ValueError("frozen UI exited early")
            hwnd=user.FindWindowW(None,"QryptPath | Cryptographic Migration Intelligence")
            if hwnd:
                owner=wintypes.DWORD()
                user.GetWindowThreadProcessId(hwnd,ctypes.byref(owner))
                if owner.value==p.pid:break
            time.sleep(.1)
        else:raise TimeoutError("frozen native window not found")
        if not user.PostMessageW(hwnd,0x10,0,0):raise OSError("window close refused")
        if p.wait(timeout=15)!=0:raise ValueError("frozen UI close failed")
        print("FROZEN_LOCAL_SUITE_WINDOW_OK synthetic_gate=true native_window=true")
    finally:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=15)

if __name__=="__main__":main(sys.argv[1])
