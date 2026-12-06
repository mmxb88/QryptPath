"""Experimental native SCM lifecycle adapter. Does not install services."""
import ctypes
import re
import sys
import threading
from ctypes import wintypes as W
from .msp_windows_pipe import bind

START_PENDING=2
RUNNING=4
STOP_PENDING=3
STOPPED=1
OWN_PROCESS=0x10
SERVICE_ERROR=1066
NAME=re.compile(r'QryptPath-Lab-[0-9a-f]{16}\Z')

class Status(ctypes.Structure):
    _fields_=[(name,W.DWORD) for name in ('service_type','state','controls','win32_exit','service_exit','checkpoint','wait_hint')]

class Lifecycle:
    """Serial status transitions; handler signals stop, never performs cleanup."""
    def __init__(self,publish):
        self.publish=publish
        self.stop=threading.Event()
        self.lock=threading.RLock()
        self.state=None
    def transition(self,state,code=0):
        allowed={None:{START_PENDING},START_PENDING:{RUNNING,STOPPED},
                 RUNNING:{STOP_PENDING,STOPPED},STOP_PENDING:{STOPPED},STOPPED:set()}
        with self.lock:
            if state not in allowed[self.state]:raise ValueError('invalid service transition')
            pending=state in (START_PENDING,STOP_PENDING)
            self.publish(Status(OWN_PROCESS,state,5 if state==RUNNING else 0,
                                SERVICE_ERROR if code else 0,code,1 if pending else 0,10000 if pending else 0))
            self.state=state
    def control(self,code):
        with self.lock:
            if code==4:return 0 # INTERROGATE, no fictitious progress
            if code not in (1,5):return 120 # not implemented
            if self.state==STOP_PENDING:return 0
            if self.state!=RUNNING:return 1061
            try:self.transition(STOP_PENDING)
            finally:self.stop.set()
            return 0

def run_scm(name,prepare,work,cleanup):
    """Service main owns initialization, work and cleanup; no fallback console."""
    if sys.platform!='win32' or type(name) is not str or not NAME.fullmatch(name):
        raise ValueError('explicit experimental service name required')
    api=ctypes.WinDLL('advapi32.dll',use_last_error=True,winmode=0x800)
    P=ctypes.c_void_p;D=W.DWORD;H=W.HANDLE;B=W.BOOL
    Main=ctypes.WINFUNCTYPE(None,D,ctypes.POINTER(W.LPWSTR))
    Handler=ctypes.WINFUNCTYPE(D,D,D,P,P)
    class Entry(ctypes.Structure):
        _fields_=[('name',W.LPWSTR),('main',Main)]
    register=bind(api,'RegisterServiceCtrlHandlerExW',[W.LPCWSTR,Handler,P],H)
    set_status=bind(api,'SetServiceStatus',[H,ctypes.POINTER(Status)],B)
    dispatch=bind(api,'StartServiceCtrlDispatcherW',[ctypes.POINTER(Entry)],B)
    result=[1]
    handle=[None]
    def publish(status):
        if not set_status(handle[0],ctypes.byref(status)):raise ctypes.WinError(ctypes.get_last_error())
    life=Lifecycle(publish)
    @Handler
    def handler(code,event_type,event_data,context):
        try:return life.control(code)
        except BaseException:
            life.stop.set()
            return 1064
    @Main
    def service_main(argc,argv):
        handle[0]=register(name,handler,None)
        if not handle[0]:return
        resource=None;code=0
        try:
            life.transition(START_PENDING)
            resource=prepare()
            life.transition(RUNNING)
            work(resource,life.stop)
        except BaseException:
            code=1
        finally:
            try:cleanup(resource)
            except BaseException:code=1
            try:
                life.transition(STOPPED,code)
                result[0]=code
            except BaseException:result[0]=1
    table=(Entry*2)(Entry(name,service_main),Entry(None,Main()))
    if not dispatch(table):raise ctypes.WinError(ctypes.get_last_error())
    return result[0]
