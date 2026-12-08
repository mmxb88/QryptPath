"""Capture only this process's native Windows window for the synthetic gallery."""
import ctypes as c
from ctypes import wintypes as w
import os
import struct
import zlib
from pathlib import Path
from .msp_report_publish import publish_report

def capture(window,path):
    if os.name!="nt":raise ValueError("Windows required")
    window.update_idletasks()
    window.update()
    user=c.WinDLL("user32",use_last_error=True)
    gdi=c.WinDLL("gdi32",use_last_error=True)
    def bind(lib,name,result,*args):
        f=getattr(lib,name);f.restype=result;f.argtypes=args
        return f
    ancestor=bind(user,"GetAncestor",w.HWND,w.HWND,w.UINT)
    rect=bind(user,"GetWindowRect",w.BOOL,w.HWND,c.POINTER(w.RECT))
    owner=bind(user,"GetWindowThreadProcessId",w.DWORD,w.HWND,c.POINTER(w.DWORD))
    visible=bind(user,"IsWindowVisible",w.BOOL,w.HWND)
    getdc=bind(user,"GetDC",w.HDC,w.HWND)
    release=bind(user,"ReleaseDC",c.c_int,w.HWND,w.HDC)
    printwin=bind(user,"PrintWindow",w.BOOL,w.HWND,w.HDC,w.UINT)
    memdc=bind(gdi,"CreateCompatibleDC",w.HDC,w.HDC)
    deldc=bind(gdi,"DeleteDC",w.BOOL,w.HDC)
    select=bind(gdi,"SelectObject",w.HANDLE,w.HDC,w.HANDLE)
    delete=bind(gdi,"DeleteObject",w.BOOL,w.HANDLE)
    class Header(c.Structure):
        _fields_=[("size",w.DWORD),("width",w.LONG),("height",w.LONG),
                  ("planes",w.WORD),("bits",w.WORD),("compression",w.DWORD),
                  ("image_size",w.DWORD),("xppm",w.LONG),("yppm",w.LONG),
                  ("colors",w.DWORD),("important",w.DWORD)]
    dib=bind(gdi,"CreateDIBSection",w.HANDLE,w.HDC,c.POINTER(Header),w.UINT,c.POINTER(c.c_void_p),w.HANDLE,w.DWORD)
    hwnd=ancestor(window.winfo_id(),2)
    pid=w.DWORD()
    bounds=w.RECT()
    if not hwnd or not visible(hwnd) or not owner(hwnd,c.byref(pid)) or pid.value!=os.getpid() or not rect(hwnd,c.byref(bounds)):
        raise ValueError("owned native window required")
    width,height=bounds.right-bounds.left,bounds.bottom-bounds.top
    if not (500<=width<=2400 and 350<=height<=1800):raise ValueError("capture bounds")
    screen=getdc(hwnd)
    if not screen:raise OSError("window DC unavailable")
    dc=bitmap=old=None
    try:
        dc=memdc(screen)
        if not dc:raise OSError("capture DC unavailable")
        ptr=c.c_void_p()
        header=Header(c.sizeof(Header),width,-height,1,32,0,width*height*4,0,0,0,0)
        bitmap=dib(dc,c.byref(header),0,c.byref(ptr),None,0)
        if not bitmap or not ptr:raise OSError("capture bitmap unavailable")
        old=select(dc,bitmap)
        if not old or old==c.c_void_p(-1).value:raise OSError("bitmap selection refused")
        if not printwin(hwnd,dc,2):raise OSError("native PrintWindow refused")
        pixels=c.string_at(ptr,width*height*4)
    finally:
        if dc and old and old!=c.c_void_p(-1).value:select(dc,old)
        if bitmap:delete(bitmap)
        if dc:deldc(dc)
        release(hwnd,screen)
    samples={pixels[(y*width+x)*4:(y*width+x)*4+3] for y in range(0,height,7) for x in range(0,width,7)}
    if len(samples)<16:raise ValueError("blank or incomplete screenshot")
    raw=bytearray()
    for y in range(height):
        bgr=pixels[y*width*4:(y+1)*width*4]
        rgb=bytearray(width*3)
        rgb[0::3]=bgr[2::4];rgb[1::3]=bgr[1::4];rgb[2::3]=bgr[0::4]
        raw.extend(b"\x00");raw.extend(rgb)
    def chunk(tag,data):
        return struct.pack(">I",len(data))+tag+data+struct.pack(">I",zlib.crc32(tag+data)&0xffffffff)
    png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",width,height,8,2,0,0,0))+chunk(b"IDAT",zlib.compress(raw,6))+chunk(b"IEND",b"")
    path=Path(path)
    if path.suffix!=".png":raise ValueError("PNG required")
    publish_report(path,png)
    return {"width":width,"height":height,"process_owned":True,"visual_review_complete":False}
