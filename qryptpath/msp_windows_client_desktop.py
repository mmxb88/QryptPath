"""Experimental read-only MSP desktop client; no database or key loading."""
import argparse
import json
import queue
import threading
import tkinter as tk
from tkinter import ttk
from .msp_windows_pipe import pipe_path,sid
from .msp_windows_overlapped import request
from .msp_dashboard import dashboard
from .msp_pilot import LABELS

class Refused(ValueError):pass

class Client:
    def __init__(self,name,owner,transport=request):
        pipe_path(name);sid(owner)
        self.name=name;self.owner=owner;self.transport=transport
        self.token=None;self.tenants={}
    def call(self,op,**args):
        result=self.transport(self.name,self.owner,op,**args)
        if type(result) is not dict or result.get('ok') is not True or set(result)!= {'ok','result'}:
            raise Refused('request refused')
        return result['result']
    def login(self,user,password):
        if self.token is not None:raise Refused('already connected')
        token=self.call('login',username=user,password=password)
        if type(token) is not str or len(token)!=43 or not token.isascii():raise Refused('invalid session')
        self.token=token
        try:return self.refresh()
        except BaseException:
            try:self.logout()
            except Exception:pass
            raise
    def refresh(self):
        if self.token is None:raise Refused('not connected')
        rows=self.call('clients',token=self.token)
        if type(rows) is not list:raise Refused('invalid inventory index')
        result={}
        for r in rows:
            if type(r) is not dict or set(r)!= {'tenant','revision'} or type(r['tenant']) is not str or type(r['revision']) is not int or not 1<=r['revision']<=1000 or r['tenant'] in result:
                raise Refused('invalid inventory index')
            result[r['tenant']]=r['revision']
        self.tenants=result
        return list(result)
    def read(self,tenant):
        if self.token is None or tenant not in self.tenants:raise Refused('selection refused')
        revision=self.tenants[tenant]
        result=self.call('read',token=self.token,tenant=tenant,revision=revision)
        if type(result) is not dict or result.get('tenant')!=tenant or result.get('revision')!=revision or type(result.get('report')) is not dict:
            raise Refused('invalid report')
        return result['report']
    def logout(self):
        token=self.token;self.token=None;self.tenants={}
        if token is not None:self.call('logout',token=token)

class Desktop:
    def __init__(self,root,client):
        self.root=root;self.client=client;self.pending=False;self.closed=False;self.closing=False
        self.results=queue.Queue()
        root.title('QryptPath MSP — client expérimental')
        root.geometry('1020x720')
        frame=ttk.Frame(root,padding=16);frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='QryptPath | Centre de migration postquantique',font=('TkDefaultFont',14,'bold')).pack(anchor='w')
        ttk.Label(frame,text='Laboratoire uniquement — données fictives. Aucun accès direct aux clés ou bases.').pack(anchor='w',pady=(4,12))
        form=ttk.Frame(frame);form.pack(fill='x')
        ttk.Label(form,text='Utilisateur').grid(row=0,column=0,sticky='w')
        self.user=ttk.Entry(form);self.user.grid(row=0,column=1,sticky='ew',padx=8)
        ttk.Label(form,text='Mot de passe').grid(row=1,column=0,sticky='w')
        self.password=ttk.Entry(form,show='*');self.password.grid(row=1,column=1,sticky='ew',padx=8)
        form.columnconfigure(1,weight=1)
        controls=ttk.Frame(frame);controls.pack(fill='x',pady=10)
        self.connect=ttk.Button(controls,text='Connexion',command=self.login);self.connect.pack(side='left')
        self.disconnect=ttk.Button(controls,text='Déconnexion',command=self.logout);self.disconnect.pack(side='left',padx=6)
        self.tenant=ttk.Combobox(controls,state='disabled');self.tenant.pack(side='left',fill='x',expand=True)
        self.read_button=ttk.Button(controls,text='Inventaire',command=self.read);self.read_button.pack(side='left',padx=6)
        self.tabs=ttk.Notebook(frame);self.tabs.pack(fill='both',expand=True)
        overview=ttk.Frame(self.tabs,padding=8);raw=ttk.Frame(self.tabs,padding=8)
        self.tabs.add(overview,text='Tableau de bord');self.tabs.add(raw,text='Rapport brut')
        self.metrics=ttk.Label(overview,text='',wraplength=940);self.metrics.pack(anchor='w',pady=4)
        self.limits=ttk.Label(overview,text='Inventaire déclaré, non vérifié. Horizon hypothétique. Calendrier minimal sans contrainte de ressources.',wraplength=940);self.limits.pack(anchor='w',pady=4)
        columns=('asset','algorithm','classification','criticality','finish')
        self.tree=ttk.Treeview(overview,columns=columns,show='headings',height=10)
        for k,h,w in zip(columns,('Actif','Algorithme','Classification','Criticité','Fin (mois)'),(140,140,270,70,90)):
            self.tree.heading(k,text=h);self.tree.column(k,width=w,stretch=True)
        self.tree.pack(fill='both',expand=True)
        self.detail=ttk.Label(overview,text='',wraplength=940);self.detail.pack(anchor='w',pady=6)
        self.rows={}
        self.tree.bind('<<TreeviewSelect>>',self.select_asset)
        self.report=tk.Text(raw,wrap='word',state='disabled');self.report.pack(fill='both',expand=True)
        self.status=ttk.Label(frame,text='Déconnecté');self.status.pack(anchor='w',pady=8)
        root.protocol('WM_DELETE_WINDOW',self.close)
        self.sync();root.after(50,self.poll)
    def sync(self):
        active=self.client.token is not None
        self.connect.configure(state='normal' if not active and not self.pending else 'disabled')
        self.disconnect.configure(state='normal' if active and not self.pending else 'disabled')
        self.read_button.configure(state='normal' if active and not self.pending else 'disabled')
        self.tenant.configure(state='readonly' if active and not self.pending else 'disabled')
    def select_asset(self,event=None):
        selected=self.tree.selection()
        row=self.rows.get(selected[0]) if selected else None
        self.detail.configure(text='' if row is None else row['action']+' | Dépendances : '+(', '.join(row['dependencies']) or 'aucune')+' | Marge scénario : '+str(row['margin']))
    def present(self,value,tenant):
        model=dashboard(value,tenant)
        self.metrics.configure(text=f"{model['tenant']} — {model['size']} actifs | Horizon {model['horizon'][0]}–{model['horizon'][1]} mois | Chemin critique minimal : {model['critical_path']} mois\n"+' · '.join(f"{LABELS[k][0]} : {n}" for k,n in model['counts'].items()))
        for row in model['rows']:
            item=self.tree.insert('','end',values=(row['id'],row['algorithm'],row['label'],row['criticality'],row['finish']))
            self.rows[item]=row
        self.display(json.dumps(value,ensure_ascii=False,indent=2))
    def display(self,text):
        if not text:
            self.metrics.configure(text='');self.detail.configure(text='');self.rows.clear()
            for item in self.tree.get_children():self.tree.delete(item)
        self.report.configure(state='normal');self.report.delete('1.0','end');self.report.insert('1.0',text);self.report.configure(state='disabled')
    def start(self,kind,fn):
        if self.pending or self.closed:return
        self.pending=True;self.sync();self.status.configure(text='Opération en cours')
        def work():
            try:self.results.put((kind,True,fn()))
            except Exception:self.results.put((kind,False,None))
        threading.Thread(target=work,daemon=True).start()
    def login(self):
        user=self.user.get();password=self.password.get();self.password.delete(0,'end')
        self.display('')
        self.start('login',lambda:self.client.login(user,password))
    def read(self):
        tenant=self.tenant.get();self.display('')
        self.start('read',lambda:self.client.read(tenant))
    def logout(self):
        self.display('');self.tenant.set('');self.tenant.configure(values=())
        self.start('logout',self.client.logout)
    def poll(self):
        if self.closed:return
        try:kind,ok,value=self.results.get_nowait()
        except queue.Empty:pass
        else:
            self.pending=False
            if ok and kind=='login':
                self.tenant.configure(values=value)
                if value:self.tenant.set(value[0])
            if ok and kind=='read':
                try:self.present(value,self.tenant.get())
                except Exception:self.display('');ok=False
            self.status.configure(text=('Déconnecté' if kind=='logout' else 'Opération terminée') if ok else 'Opération refusée ou interrompue')
            self.sync()
        if self.closing and not self.pending:
            self.close()
            if self.closed:return
        self.root.after(50,self.poll)
    def close(self):
        self.closing=True
        # Never race logout with an in-flight call. Expiring server token is the fallback.
        if self.pending:
            self.status.configure(text='Opération en cours — fermeture après achèvement')
            return
        if self.client.token is not None:
            self.logout()
            return
        self.closed=True;self.display('');self.password.delete(0,'end');self.root.destroy()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pipe',required=True);p.add_argument('--owner-sid',required=True)
    p.add_argument('--synthetic-only',action='store_true',required=True)
    a=p.parse_args()
    root=tk.Tk();Desktop(root,Client(a.pipe,a.owner_sid));root.mainloop()
if __name__=='__main__':main()
