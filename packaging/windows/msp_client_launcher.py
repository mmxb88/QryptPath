"""Frozen Windows graphical client candidate; synthetic qualification only."""
import json
import sys
import time
import tempfile
from pathlib import Path
from unittest.mock import patch
import tkinter as tk
from qryptpath.msp_windows_client_desktop import Client,Desktop,main
from qryptpath.msp_windows_overlapped import request

from qryptpath.msp_windows_lab_credentials import analyst

def lab_live_test(pipe,owner,credential_path):
    if not getattr(sys,'frozen',False):raise ValueError('frozen binary required')
    root=tk.Tk();root.withdraw()
    model=Client(pipe,owner)
    desktop=Desktop(root,model)
    def wait():
        until=time.monotonic()+35
        while desktop.pending and time.monotonic()<until:
            root.update();time.sleep(.01)
        assert not desktop.pending,'GUI operation timed out'
    try:
        desktop.user.insert(0,'analyst')
        desktop.password.insert(0,analyst(credential_path))
        desktop.connect.invoke();wait()
        assert desktop.password.get()==''
        assert model.token is not None and model.tenants=={'alpha':2}
        assert tuple(desktop.tenant['values'])==('alpha',)
        desktop.read_button.invoke();wait()
        report=json.loads(desktop.report.get('1.0','end'))
        assert report['inventory_size']==5 and report['analysis']['tenant']=='alpha'
        assert len(desktop.tree.get_children())==5
        desktop.history_button.invoke();wait()
        assert (desktop.before.get(),desktop.after.get())==('1','2')
        desktop.compare_button.invoke();wait()
        assert 'Révisions 1 → 2' in desktop.progress_text.get('1.0','end')
        assert 'aucune preuve' in desktop.progress_text.get('1.0','end')
        with tempfile.TemporaryDirectory() as folder:
            dest=Path(folder)/'report.html'
            with patch('qryptpath.msp_windows_client_desktop.messagebox.askyesno',return_value=True),patch('qryptpath.msp_windows_client_desktop.filedialog.asksaveasfilename',return_value=str(dest)):
                desktop.export_button.invoke();wait()
            assert 'Révision d’inventaire: 2' in dest.read_text(encoding='utf-8')
        token=model.token
        desktop.disconnect.invoke();wait()
        assert model.token is None and not model.tenants
        assert not desktop.report.get('1.0','end').strip()
        assert request(pipe,owner,'clients',token=token)['error']=='permission-refused'
        desktop.close();assert desktop.closed
        print('SCM_RPC_DESKTOP_OK frozen=true native_tk=true live_rpc=true scoped_inventory=true logout_revoked=true dashboard=true history=true comparison=true export=true',flush=True)
        return 0
    finally:
        if not desktop.closed:root.destroy()

if __name__=='__main__':
    if len(sys.argv)==5 and sys.argv[1]=='--lab-live-test':
        raise SystemExit(lab_live_test(sys.argv[2],sys.argv[3],sys.argv[4]))
    main()
