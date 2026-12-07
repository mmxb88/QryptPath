"""Local Alpha5 graphical package assistant.

Synthetic evaluation only. No elevation, SCM calls, account creation, key
access, or data deletion. Keep trusted verifier code outside the build tree.
"""
import queue
import threading
from pathlib import Path
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from stage_local_build import verify,stage,HEX

class Assistant(ttk.Frame):
    def __init__(self,root):
        super().__init__(root,padding=24)
        self.root=root
        self.pack(fill='both',expand=True)
        root.title('QryptPath | Package Assistant')
        root.minsize(650,440)
        root.protocol('WM_DELETE_WINDOW',self.close)
        self.busy=False
        self.results=queue.Queue()
        self.fields={k:tk.StringVar() for k in ('package','receipt','digest','destination')}
        self.controls=[]
        ttk.Label(self,text='QryptPath',font=('Segoe UI',22,'bold')).grid(row=0,column=0,columnspan=3,sticky='w')
        ttk.Label(self,text='Alpha 5 | Local package verification and staging').grid(row=1,column=0,columnspan=3,sticky='w',pady=(0,16))
        ttk.Label(self,text='Synthetic evaluation only. No service installation or data deletion.',wraplength=560).grid(row=2,column=0,columnspan=3,sticky='w',pady=(0,12))
        for i,(key,label) in enumerate((('package','Compiled package folder'),('receipt','Build receipt JSON'),
                ('digest','Independently retained SHA-256'),('destination','New staging folder'))):
            row=3+2*i
            ttk.Label(self,text=label).grid(row=row,column=0,columnspan=3,sticky='w',pady=(8,2))
            field=ttk.Entry(self,textvariable=self.fields[key])
            field.grid(row=row+1,column=0,columnspan=3 if key=='digest' else 2,sticky='ew')
            self.controls.append(field)
            if key!='digest':
                b=ttk.Button(self,text='Browse',command=lambda k=key:self.browse(k))
                b.grid(row=row+1,column=2,padx=(8,0),sticky='e')
                self.controls.append(b)
        actions=ttk.Frame(self)
        actions.grid(row=11,column=0,columnspan=3,sticky='w',pady=(18,10))
        for label,action in (('Verify package','verify'),('Stage verified package','stage')):
            b=ttk.Button(actions,text=label,command=lambda a=action:self.start(a))
            b.pack(side='left',padx=(0,8));self.controls.append(b)
        self.progress=ttk.Progressbar(self,mode='indeterminate')
        self.progress.grid(row=12,column=0,columnspan=3,sticky='ew')
        self.status=tk.StringVar(value='Select a local build and its trusted receipt.')
        ttk.Label(self,textvariable=self.status,wraplength=560).grid(row=13,column=0,columnspan=3,sticky='w',pady=(10,0))
        self.columnconfigure(0,weight=1)
        for value in self.fields.values():
            value.trace_add('write',self.inputs_changed)

    def inputs_changed(self,*_):
        if not self.busy:
            self.status.set('Inputs changed. Verify the selected package again.')

    def browse(self,key):
        if key=='package':
            result=filedialog.askdirectory(parent=self.root,mustexist=True)
        elif key=='receipt':
            result=filedialog.askopenfilename(parent=self.root,filetypes=[('Build receipt','*.json')])
        else:
            # Choose a parent, not an existing target. Refuse collisions in stage().
            result=filedialog.askdirectory(parent=self.root,mustexist=True)
            if result:result=str(Path(result)/'QryptPath-staged')
        if result:self.fields[key].set(result)

    def start(self,action):
        if self.busy:return
        if action not in ('verify','stage'):
            raise ValueError('unsupported package operation')
        data={k:v.get().strip() for k,v in self.fields.items()}
        if not data['package'] or not data['receipt'] or not HEX.fullmatch(data['digest']):
            messagebox.showerror('Missing inputs','Select a package, receipt and trusted lowercase SHA-256.',parent=self.root)
            return
        if action=='stage':
            if not data['destination']:
                messagebox.showerror('Missing destination','Select a new staging folder.',parent=self.root);return
            if not messagebox.askyesno('Confirm staging','Copy only the verified synthetic package into the new folder? No service will be installed.',parent=self.root):
                return
        self.busy=True
        for c in self.controls:c.configure(state='disabled')
        self.status.set('Verifying package. No service changes are being made.')
        self.progress.start(12)
        try:
            threading.Thread(target=self.worker,args=(action,data),daemon=True).start()
        except Exception:
            self.finish(False,'Operation could not start. No worker was admitted.')
            return
        self.after(80,self.poll)

    def worker(self,action,data):
        try:
            if action=='verify':
                n=len(verify(data['package'],data['receipt'],data['digest']))
                result=f'Verified {n} files. Package was not modified.'
            elif action=='stage':
                proof=stage(data['package'],data['receipt'],data['digest'],data['destination'],authorized=True)
                result=f"Staged and reverified {proof['files']} files. No service installed."
            else:
                raise ValueError('unsupported package operation')
            self.results.put((True,result))
        except Exception as exc:
            # Do not expose filesystem paths or credentials through unexpected exceptions.
            reason=str(exc) if type(exc) is ValueError else type(exc).__name__
            suffix=' Any partial staging folder was retained.' if action=='stage' else ''
            self.results.put((False,'Operation refused: '+reason+'.'+suffix))

    def poll(self):
        try:ok,message=self.results.get_nowait()
        except queue.Empty:
            self.after(80,self.poll);return
        self.finish(ok,message)

    def finish(self,ok,message):
        self.progress.stop()
        self.busy=False
        for c in self.controls:c.configure(state='normal')
        self.status.set(message)
        if not ok:messagebox.showerror('Verification refused',message,parent=self.root)

    def close(self):
        if self.busy:
            self.status.set('Operation in progress. Close is disabled until verification completes.')
            return
        self.root.destroy()

def main():
    root=tk.Tk()
    Assistant(root)
    root.mainloop()
if __name__=='__main__':main()
