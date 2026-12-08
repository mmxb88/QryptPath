"""Experimental MSP desktop client with server-authorized revisions and accounts; no direct database or key loading."""
import argparse
import json
import queue
import threading
import tkinter as tk
from tkinter import ttk,filedialog,messagebox
from .msp_windows_pipe import pipe_path,sid
from .msp_windows_overlapped import request
from .msp_dashboard import dashboard,revision_history,progress
from .msp_pilot import LABELS
from .msp_client_export import export_inventory
from .msp_client_import import prepare_file,prepare,arguments,PreparedImport
from .msp_client_accounts import account_directory,new_account
from .msp_discovery_session import DiscoverySession
from .msp_tls_discovery import observe as observe_tls, validate_endpoint, migration_action
from .msp_discovery_draft import append_draft,read_base
from .msp_tls_draft import append_tls_draft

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
        from .core import identifier
        for tenant in result:
            try:identifier(tenant)
            except ValueError:raise Refused('invalid inventory identifier') from None
        self.tenants=result
        return list(result)
    def read(self,tenant):
        if self.token is None or tenant not in self.tenants:raise Refused('selection refused')
        revision=self.tenants[tenant]
        result=self.call('read',token=self.token,tenant=tenant,revision=revision)
        if type(result) is not dict or result.get('tenant')!=tenant or type(result.get('revision')) is not int or result.get('revision')!=revision or type(result.get('report')) is not dict:
            raise Refused('invalid report')
        try:dashboard(result['report'],tenant)
        except (ValueError,TypeError,KeyError,AttributeError):raise Refused('invalid report content') from None
        return result['report']
    def export(self,tenant,destination,language='fr'):
        # Fetch again through the service; never export a cached or revoked session.
        report=self.read(tenant)
        return export_inventory(report,tenant,self.tenants[tenant],destination,language)
    def prepare_import(self,tenant,path,horizon):
        if self.token is None or tenant not in self.tenants:raise Refused('selection refused')
        return prepare_file(path,tenant,self.tenants[tenant],horizon)
    def prepare_discovered(self,tenant,observation,fingerprint,path,**review):
        if self.token is None or tenant not in self.tenants:raise Refused('selection refused')
        report=self.read(tenant)
        base,fmt=read_base(path)
        return append_draft(observation,fingerprint,base,fmt,tenant,self.tenants[tenant],
                            report['analysis']['horizon_months'],report['source_sha256'],**review)
    def prepare_tls(self,tenant,observation,path,**review):
        if self.token is None or tenant not in self.tenants:raise Refused('selection refused')
        report=self.read(tenant)
        base,fmt=read_base(path)
        return append_tls_draft(observation,base,fmt,tenant,self.tenants[tenant],
                                report['analysis']['horizon_months'],report['source_sha256'],**review)
    def prepare_tenant(self,tenant,path,horizon):
        if self.token is None or tenant in self.tenants:raise Refused('new tenant required')
        # Local preview only; administrative permission is enforced by the service.
        return prepare_file(path,tenant,0,horizon)
    def commit_import(self,p):
        if not isinstance(p,PreparedImport) or self.token is None or self.tenants.get(p.tenant,0)!=p.expected_revision:
            raise Refused('stale preview')
        if prepare(p.raw,p.fmt,p.tenant,p.expected_revision,p.horizon)!=p:raise Refused('invalid preview')
        try:
            revision=self.call('save',**arguments(p,self.token))
            if type(revision) is not int or revision!=p.expected_revision+1:raise Refused('unexpected revision')
        except Exception:
            # A lost response can conceal a successful commit. Never retry the save.
            try:self.logout()
            except Exception:pass
            raise
        self.tenants[p.tenant]=revision
        return revision
    def list_users(self):
        if self.token is None:raise Refused('not connected')
        return account_directory(self.call('list_users',token=self.token))
    def mutate_account(self,operation,**args):
        if self.token is None:raise Refused('not connected')
        try:
            if self.call(operation,token=self.token,**args) is not None:raise Refused('unexpected mutation result')
        except Exception:
            # A lost response may conceal an account mutation. No retry.
            try:self.logout()
            except Exception:pass
            raise
    def add_user(self,username,password,role,tenant):
        self.mutate_account('add_user',**new_account(username,password,role,tenant,self.tenants))
    def revoke_user(self,username):
        from .core import identifier
        self.mutate_account('revoke_user',username=identifier(username))
    def history(self,tenant):
        if self.token is None or tenant not in self.tenants:raise Refused('selection refused')
        return revision_history(self.call('history',token=self.token,tenant=tenant))
    def compare(self,tenant,before,after,horizon):
        if self.token is None or tenant not in self.tenants or type(before) is not int or type(after) is not int or not 1<=before<after<=1000:
            raise Refused('comparison refused')
        return progress(self.call('compare',token=self.token,tenant=tenant,before=before,after=after),tenant,before,after,horizon)
    def logout(self):
        token=self.token;self.token=None;self.tenants={}
        if token is not None:self.call('logout',token=token)

def scrollable_widget(parent, factory, **options):
    """Keep native widgets and add keyboard/mouse-accessible vertical scrolling."""
    container=ttk.Frame(parent)
    container.pack(fill='both',expand=True)
    widget=factory(container,**options)
    scroll=ttk.Scrollbar(container,orient='vertical',command=widget.yview)
    widget.configure(yscrollcommand=scroll.set)
    scroll.pack(side='right',fill='y');widget.pack(side='left',fill='both',expand=True)
    return widget

class Desktop:
    def __init__(self,root,client,*,local_profile=False):
        self.root=root;self.client=client;self.pending=False;self.closed=False;self.closing=False
        self.results=queue.Queue()
        root.title('QryptPath MSP — client expérimental')
        root.geometry('1120x780')
        root.minsize(860,600)
        frame=ttk.Frame(root,padding=16);frame.pack(fill='both',expand=True)
        ttk.Label(frame,text='QryptPath | Centre de migration postquantique',font=('TkDefaultFont',14,'bold')).pack(anchor='w')
        ttk.Label(frame,text=('Laboratoire local — opérateur de confiance, bases et clés dans ce processus, sans service.' if local_profile else 'Laboratoire uniquement — données fictives. Aucun accès direct aux clés ou bases.')).pack(anchor='w',pady=(4,12))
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
        self.export_button=ttk.Button(controls,text='Exporter HTML',command=self.export);self.export_button.pack(side='left')
        self.scope_label=ttk.Label(frame,text='Aucune entreprise sélectionnée',wraplength=940)
        self.scope_label.pack(anchor='w',pady=(0,6))
        self.tabs=ttk.Notebook(frame);self.tabs.pack(fill='both',expand=True)
        self.tabs.enable_traversal()
        overview=ttk.Frame(self.tabs,padding=8);raw=ttk.Frame(self.tabs,padding=8)
        self.tabs.add(overview,text='Tableau de bord');self.tabs.add(raw,text='Rapport brut')
        track=ttk.Frame(self.tabs,padding=8);self.tabs.add(track,text='Suivi des révisions')
        self.history_rows={};self.history_tenant=None
        toolbar=ttk.Frame(track);toolbar.pack(fill='x')
        self.history_button=ttk.Button(toolbar,text='Charger historique',command=self.history);self.history_button.pack(side='left')
        self.before=ttk.Combobox(toolbar,width=8,state='disabled');self.before.pack(side='left',padx=6)
        self.after=ttk.Combobox(toolbar,width=8,state='disabled');self.after.pack(side='left')
        self.compare_button=ttk.Button(toolbar,text='Comparer avant / après',command=self.compare);self.compare_button.pack(side='left',padx=6)
        self.progress_text=scrollable_widget(track,tk.Text,wrap='word',state='disabled')
        imp=ttk.Frame(self.tabs,padding=8);self.tabs.add(imp,text='Importer un inventaire')
        self.prepared=None
        ttk.Label(imp,text='CSV ou JSON synthétique. Le serveur contrôle les autorisations et la révision.',wraplength=940).pack(anchor='w',pady=8)
        horizon=ttk.Frame(imp);horizon.pack(fill='x')
        ttk.Label(horizon,text='Horizon scénario (mois) :').pack(side='left')
        self.horizon_lo=ttk.Entry(horizon,width=7);self.horizon_lo.pack(side='left',padx=5)
        self.horizon_hi=ttk.Entry(horizon,width=7);self.horizon_hi.pack(side='left',padx=5)
        self.preview_button=ttk.Button(imp,text='Choisir et valider un fichier',command=self.preview_import);self.preview_button.pack(anchor='w',pady=8)
        self.import_preview=ttk.Label(imp,text='',wraplength=900);self.import_preview.pack(anchor='w',pady=8)
        self.save_button=ttk.Button(imp,text='Confirmer la nouvelle révision',command=self.save_import);self.save_button.pack(anchor='w',pady=8)
        accounts=ttk.Frame(self.tabs,padding=8);self.tabs.add(accounts,text='Administration')
        self.account_rows={}
        self.account_load=ttk.Button(accounts,text='Charger les utilisateurs (admin)',command=self.load_accounts);self.account_load.pack(anchor='w')
        self.account_tree=scrollable_widget(accounts,ttk.Treeview,columns=('user','role','tenant','active'),show='headings',height=8,selectmode='browse')
        for k,h in zip(('user','role','tenant','active'),('Utilisateur','Rôle','Entreprise','État')):
            self.account_tree.heading(k,text=h);self.account_tree.column(k,width=170)
        self.account_tree.bind('<<TreeviewSelect>>',lambda e:self.sync())
        entry=ttk.Frame(accounts);entry.pack(fill='x')
        self.account_fields={}
        for k,label in (('username','Utilisateur'),('password','Mot de passe'),('role','Rôle'),('tenant','Entreprise')):
            col=len(self.account_fields)
            ttk.Label(entry,text=label).grid(row=0,column=col,sticky='w')
            w=ttk.Combobox(entry,width=19,state='disabled') if k in ('role','tenant') else ttk.Entry(entry,width=20,show='*' if k=='password' else '')
            w.grid(row=1,column=col,padx=3,sticky='ew');self.account_fields[k]=w
        self.account_fields['role'].configure(values=('viewer','analyst'))
        create=ttk.Frame(accounts);create.pack(fill='x',pady=8)
        ttk.Label(create,text='Nouvelle entreprise (identifiant)').pack(side='left')
        self.new_tenant=ttk.Entry(create,width=24);self.new_tenant.pack(side='left',padx=6)
        self.tenant_create=ttk.Button(create,text='Valider le premier inventaire',command=self.preview_tenant);self.tenant_create.pack(side='left')
        self.account_add=ttk.Button(accounts,text='Créer le compte',command=self.add_account);self.account_add.pack(side='left',pady=8)
        self.account_revoke=ttk.Button(accounts,text='Révoquer le compte sélectionné',command=self.revoke_account);self.account_revoke.pack(side='left',padx=8)
        discovery=ttk.Frame(self.tabs,padding=8);self.tabs.add(discovery,text='Découverte locale')
        self.discovery=DiscoverySession()
        ttk.Label(discovery,text='Lecture seule sur cette machine de laboratoire. Aucun envoi au serveur, aucune preuve de conformité ou d’usage.',wraplength=940).pack(anchor='w',pady=6)
        scopes=ttk.Frame(discovery);scopes.pack(fill='x')
        self.discovery_location=ttk.Combobox(scopes,values=('CurrentUser','LocalMachine'),width=16,state='readonly')
        self.discovery_location.set('CurrentUser');self.discovery_location.pack(side='left')
        self.discovery_store=ttk.Combobox(scopes,values=('My','CA','Root'),width=8,state='readonly')
        self.discovery_store.set('My');self.discovery_store.pack(side='left',padx=6)
        self.discovery_button=ttk.Button(scopes,text='Observer les certificats',command=self.collect_discovery);self.discovery_button.pack(side='left')
        self.discovery_summary=ttk.Label(discovery,text='',wraplength=940);self.discovery_summary.pack(anchor='w',pady=8)
        self.discovery_tree=scrollable_widget(discovery,ttk.Treeview,columns=('fingerprint','key','signature'),show='headings')
        for k,h,w in (('fingerprint','SHA-256 du certificat',440),('key','Clé publique',150),('signature','Signature',150)):
            self.discovery_tree.heading(k,text=h);self.discovery_tree.column(k,width=w)
        self.discovery_tree.configure(selectmode='browse')
        self.discovery_tree.bind('<<TreeviewSelect>>',lambda e:self.sync())
        self.discovery_draft=ttk.Button(discovery,text='Préparer un actif à partir de la sélection',command=self.draft_discovery);self.discovery_draft.pack(anchor='w',pady=6)
        tls=ttk.Frame(self.tabs,padding=8);self.tabs.add(tls,text='Observation TLS')
        self.tls_result=None;self.tls_tenant=None;self.tls_scope=None;self.discovery_scope=None
        ttk.Label(tls,text='Un service autorisé à la fois. Pas de balayage réseau, pas de requête applicative, aucune conclusion PQC.',wraplength=940).pack(anchor='w',pady=6)
        tls_controls=ttk.Frame(tls);tls_controls.pack(fill='x')
        ttk.Label(tls_controls,text='DNS / IP').pack(side='left')
        self.tls_host=ttk.Entry(tls_controls,width=35);self.tls_host.pack(side='left',padx=6)
        ttk.Label(tls_controls,text='Port').pack(side='left')
        self.tls_port=ttk.Entry(tls_controls,width=7);self.tls_port.insert(0,'443');self.tls_port.pack(side='left',padx=6)
        self.tls_button=ttk.Button(tls_controls,text='Observer TLS',command=self.collect_tls);self.tls_button.pack(side='left')
        self.tls_draft=ttk.Button(tls,text='Préparer un actif TLS',command=self.draft_tls);self.tls_draft.pack(anchor='w',pady=6)
        self.tls_text=scrollable_widget(tls,tk.Text,wrap='word',state='disabled')
        self.discovery_location.bind('<<ComboboxSelected>>',self.discovery_scope_changed)
        self.discovery_store.bind('<<ComboboxSelected>>',self.discovery_scope_changed)
        self.tenant.bind('<<ComboboxSelected>>',self.tenant_changed)
        self.metrics=ttk.Label(overview,text='',wraplength=940);self.metrics.pack(anchor='w',pady=4)
        self.limits=ttk.Label(overview,text='Inventaire déclaré, non vérifié. Horizon hypothétique. Calendrier minimal sans contrainte de ressources.',wraplength=940);self.limits.pack(anchor='w',pady=4)
        columns=('asset','algorithm','classification','criticality','finish')
        self.tree=scrollable_widget(overview,ttk.Treeview,columns=columns,show='headings',height=10)
        for k,h,w in zip(columns,('Actif','Algorithme','Classification','Criticité','Fin (mois)'),(140,140,270,70,90)):
            self.tree.heading(k,text=h);self.tree.column(k,width=w,stretch=True)
        self.detail=ttk.Label(overview,text='',wraplength=940);self.detail.pack(anchor='w',pady=6)
        self.rows={}
        self.tree.bind('<<TreeviewSelect>>',self.select_asset)
        self.report=scrollable_widget(raw,tk.Text,wrap='word',state='disabled')
        self.status=ttk.Label(frame,text='Déconnecté');self.status.pack(anchor='w',pady=8)
        root.protocol('WM_DELETE_WINDOW',self.close)
        self.timer=None
        root.bind('<Destroy>',self.destroyed,add='+')
        self.sync();self.timer=root.after(50,self.poll)
    def destroyed(self,event):
        if event.widget is self.root and self.timer is not None:
            self.root.after_cancel(self.timer);self.timer=None
    def sync(self):
        active=self.client.token is not None
        tenant=self.tenant.get()
        revision=self.client.tenants.get(tenant) if active else None
        self.scope_label.configure(text=f'Entreprise : {tenant}  |  Révision sélectionnée : {revision}' if revision is not None else 'Aucune entreprise sélectionnée')
        self.connect.configure(state='normal' if not active and not self.pending else 'disabled')
        self.disconnect.configure(state='normal' if active and not self.pending else 'disabled')
        self.read_button.configure(state='normal' if active and not self.pending and self.tenant.get() in self.client.tenants else 'disabled')
        self.tenant.configure(state='readonly' if active and not self.pending else 'disabled')
        available=active and not self.pending
        self.discovery_button.configure(state='normal' if available else 'disabled')
        for w in (self.tls_host,self.tls_port,self.tls_button):w.configure(state='normal' if available else 'disabled')
        self.tls_draft.configure(state='normal' if available and self.tls_result is not None and self.scope_current(self.tls_scope) and self.tls_tenant==self.tenant.get() and self.tls_tenant in self.client.tenants else 'disabled')
        self.discovery_draft.configure(state='normal' if available and self.scope_current(self.discovery_scope) and self.discovery.raw is not None and self.discovery_tree.selection() and self.tenant.get() in self.client.tenants else 'disabled')
        for w in (self.discovery_location,self.discovery_store):w.configure(state='readonly' if available else 'disabled')
        admin=available and bool(self.account_rows)
        self.account_load.configure(state='normal' if available else 'disabled')
        self.account_add.configure(state='normal' if admin else 'disabled')
        self.new_tenant.configure(state='normal' if admin else 'disabled')
        self.tenant_create.configure(state='normal' if admin else 'disabled')
        selected=self.account_tree.selection()
        row=self.account_rows.get(selected[0]) if selected else None
        self.account_revoke.configure(state='normal' if admin and row and row['role']!='admin' and row['active'] else 'disabled')
        self.account_fields['tenant'].configure(values=tuple(self.client.tenants) if admin else ())
        for k,w in self.account_fields.items():w.configure(state=('readonly' if k in ('role','tenant') else 'normal') if admin else 'disabled')
        ready=available and self.history_tenant==self.tenant.get() and len(self.history_rows)>1
        self.history_button.configure(state='normal' if available and self.tenant.get() in self.client.tenants else 'disabled')
        permitted=available and self.tenant.get() in self.client.tenants
        self.preview_button.configure(state='normal' if permitted else 'disabled')
        self.save_button.configure(state='normal' if permitted and self.prepared is not None and self.prepared.tenant==self.tenant.get() and self.prepared.expected_revision==self.client.tenants[self.tenant.get()] else 'disabled')
        for widget in (self.horizon_lo,self.horizon_hi):widget.configure(state='normal' if permitted else 'disabled')
        self.export_button.configure(state='normal' if available and self.tenant.get() in self.client.tenants else 'disabled')
        self.compare_button.configure(state='normal' if ready else 'disabled')
        for widget in (self.before,self.after):widget.configure(state='readonly' if ready else 'disabled')
    def observation_scope(self):
        tenant=self.tenant.get()
        if self.client.token is None or tenant not in self.client.tenants:return None
        return (self.client.token,tenant,self.client.tenants[tenant])
    def scope_current(self,scope):
        return scope is not None and not self.closed and not self.closing and scope==self.observation_scope()
    def clear_tls(self):
        self.tls_result=None;self.tls_tenant=None;self.tls_scope=None
        self.tls_draft.configure(state='disabled')
        self.tls_text.configure(state='normal');self.tls_text.delete('1.0','end');self.tls_text.configure(state='disabled')
    def collect_tls(self):
        if self.pending or self.closed or self.client.token is None:return
        self.clear_tls()
        scope=self.observation_scope()
        if scope is None:return
        try:
            host,port=validate_endpoint(self.tls_host.get(),int(self.tls_port.get()))
        except (ValueError,TypeError):
            self.status.configure(text='Un nom DNS ou une adresse IP et un port valides sont requis.');return
        if not messagebox.askyesno('Observation TLS autorisée',f'Confirmez-vous la permission de contacter {host}:{port}, y compris ses adresses résolues ? Une observation TLS avec vérification du certificat, sans requête applicative.',parent=self.root):return
        if self.pending or not self.scope_current(scope):return
        self.tls_tenant=scope[1];self.tls_scope=scope
        def collect():
            result=observe_tls(host,port,authorized=True)
            if type(result) is not dict or (result.get('host'),result.get('port'))!=(host,port):raise ValueError('TLS endpoint mismatch')
            return result
        self.start('tls',collect)
    def present_tls(self,r):
        self.tls_result=r
        lines=[f"{r['host']}:{r['port']}",f"Protocole : {r['protocol']}",f"Suite : {r['cipher_suite']}",f"SHA-256 du certificat : {r['certificate_sha256']}",f"UTC : {r['observed_at']}",('Confiance : profil local et nom du serveur vérifiés.' if r.get('certificate_hostname_verified') is True and r.get('handshake_completed') is True else 'Confiance : vérification non établie.'),f"Groupe négocié : {r.get('negotiated_key_exchange','not-observed')}",f"Classification du groupe : {r.get('key_exchange_classification','unknown')}",f"Signature de la poignée de main : {r.get('server_handshake_signature','not-observed')}",'Signature du certificat : non observée.','Statut postquantique : inconnu.','Aucune conclusion de conformité, de révocation ou de couverture complète.']
        lines.extend(['','Prochaine action : '+migration_action(r)])
        self.tls_text.configure(state='normal');self.tls_text.insert('1.0','\n'.join(lines));self.tls_text.configure(state='disabled')
    def draft_tls(self):
        tenant=self.tenant.get()
        if self.pending or self.closed or self.client.token is None or self.tls_result is None or self.tls_tenant!=tenant or tenant not in self.client.tenants:return
        scope=self.tls_scope
        if not self.scope_current(scope):return
        self.clear_import();self.sync()
        from tkinter import simpledialog
        ask=lambda title,prompt:simpledialog.askstring(title,prompt,parent=self.root)
        observation=dict(self.tls_result)
        if not messagebox.askyesno('Revue TLS manuelle',f"Confirmez que {observation['host']}:{observation['port']} appartient au périmètre autorisé de {tenant}. Seuls un actif déclaré et une référence SHA-256 seront préparés, sans enregistrement.",parent=self.root):return
        asset=ask('Identifiant','Identifiant unique de l’actif TLS :')
        if asset is None:return
        duration=simpledialog.askinteger('Durée','Durée de migration estimée (mois, 1–1200)',minvalue=1,maxvalue=1200,parent=self.root)
        if duration is None:return
        criticality=simpledialog.askinteger('Criticité','Criticité déclarée (1–5)',minvalue=1,maxvalue=5,parent=self.root)
        if criticality is None:return
        value=ask('Confidentialité','Durée de confidentialité en mois ; vide si inconnue')
        if value is None:return
        try:confidentiality=int(value) if value else None
        except ValueError:self.status.configure(text='Durée invalide.');return
        deps=ask('Dépendances','Identifiants existants séparés par | ; vide si aucune dépendance déclarée.')
        if deps is None:return
        path=filedialog.askopenfilename(parent=self.root,title='Fichier source exact de la révision actuelle',filetypes=[('Inventaires','*.csv *.json')])
        if not path:return
        if self.pending or not self.scope_current(scope) or self.tls_scope!=scope or self.tls_result!=observation:return
        self.start('tls-draft',lambda:self.client.prepare_tls(tenant,observation,path,asset_id=asset,duration=duration,criticality=criticality,confidentiality=confidentiality,dependencies=deps.split('|') if deps else [],confirmed=True))
    def clear_discovery(self):
        self.clear_tls()
        for w in (self.tls_host,self.tls_port):
            w.configure(state='normal');w.delete(0,'end')
        self.tls_port.insert(0,'443')
        self.discovery.clear();self.discovery_scope=None
        self.discovery_tree.delete(*self.discovery_tree.get_children())
        self.discovery_summary.configure(text='')
    def discovery_scope_changed(self,event=None):
        if not self.pending:self.clear_discovery()
    def collect_discovery(self):
        if self.pending or self.closed or self.client.token is None:return
        scope=self.observation_scope()
        if scope is None:return
        location=self.discovery_location.get();store=self.discovery_store.get()
        if not messagebox.askyesno('Découverte locale',f'Autorisez-vous la lecture du magasin {location}/{store} de cette machine de laboratoire ? Les empreintes restent dans cette fenêtre.',parent=self.root):return
        if self.pending or not self.scope_current(scope) or (location,store)!=(self.discovery_location.get(),self.discovery_store.get()):return
        self.discovery_scope=scope
        self.discovery_tree.delete(*self.discovery_tree.get_children())
        self.discovery_summary.configure(text='')
        self.start('discovery',lambda:self.discovery.collect(location,store,authorized=True))
    def draft_discovery(self):
        if self.pending or self.closed or self.discovery.raw is None:return
        selected=self.discovery_tree.selection()
        tenant=self.tenant.get()
        if not selected or tenant not in self.client.tenants:return
        scope=self.discovery_scope;raw=self.discovery.raw
        if not self.scope_current(scope):return
        fingerprint=self.discovery_tree.item(selected[0],'values')[0]
        from tkinter import simpledialog
        ask=lambda title,prompt:simpledialog.askstring(title,prompt,parent=self.root)
        if not messagebox.askyesno('Revue manuelle','Confirmez que ce certificat est pertinent pour cette entreprise de laboratoire. La clé publique ne prouve pas son usage ; aucun envoi de l’empreinte avant confirmation de la révision.',parent=self.root):return
        asset=ask('Identifiant','Identifiant unique de l’actif applicatif :')
        if asset is None:return
        role=ask('Usage déclaré','Usage vérifié manuellement : signature, key-establishment ou unknown')
        if role is None:return
        duration=simpledialog.askinteger('Durée','Durée de migration estimée (mois, 1–1200)',minvalue=1,maxvalue=1200,parent=self.root)
        if duration is None:return
        criticality=simpledialog.askinteger('Criticité','Criticité déclarée (1–5)',minvalue=1,maxvalue=5,parent=self.root)
        if criticality is None:return
        confidentiality=None
        if role=='key-establishment':
            value=ask('Confidentialité','Durée de confidentialité en mois ; vide si inconnue')
            if value is None:return
            try:confidentiality=int(value) if value else None
            except ValueError:self.status.configure(text='Durée invalide.');return
        deps=ask('Dépendances','Identifiants existants séparés par | ; vide si aucune dépendance déclarée.')
        if deps is None:return
        path=filedialog.askopenfilename(parent=self.root,title='Fichier source exact de la révision actuelle',filetypes=[('Inventaires','*.csv *.json')])
        if not path:return
        if self.pending or not self.scope_current(scope) or self.discovery_scope!=scope or self.discovery.raw!=raw or self.discovery_tree.selection()!=selected:return
        self.clear_import()
        self.start('discovery-draft',lambda:self.client.prepare_discovered(tenant,raw,fingerprint,path,asset_id=asset,role=role,duration=duration,criticality=criticality,confidentiality=confidentiality,dependencies=deps.split('|') if deps else [],confirmed=True))
    def present_discovery(self,value):
        q,delta=value
        self.discovery_tree.delete(*self.discovery_tree.get_children())
        for r in q['rows']:
            key,sig=r['algorithms']
            def describe(a):return a['algorithm'] or 'Inconnu'
            self.discovery_tree.insert('','end',values=(r['sha256'],describe(key),describe(sig)))
        summary=f"{q['location']}/{q['store']} : {q['total']} certificats observés. Usage et confiance non vérifiés."
        if delta is not None:summary+=f" Ajoutés : {len(delta['added'])} ; retirés : {len(delta['removed'])} ; conservés : {delta['retained']}."
        self.discovery_summary.configure(text=summary)
    def clear_accounts(self):
        self.account_rows={}
        self.new_tenant.configure(state='normal');self.new_tenant.delete(0,'end')
        self.account_tree.delete(*self.account_tree.get_children())
        for k,w in self.account_fields.items():
            w.configure(state='normal');w.delete(0,'end')
    def preview_tenant(self):
        if self.pending or self.closed or not self.account_rows:return
        name=self.new_tenant.get()
        from .core import identifier
        try:
            identifier(name)
            if name in self.client.tenants:raise ValueError('existing tenant')
        except ValueError:
            self.status.configure(text='Identifiant nouveau et valide requis.');return
        from tkinter import simpledialog
        lo=simpledialog.askinteger('Horizon','Horizon minimal (mois)',parent=self.root,minvalue=1,maxvalue=1200)
        if lo is None:return
        hi=simpledialog.askinteger('Horizon','Horizon maximal (mois)',parent=self.root,minvalue=lo,maxvalue=1200)
        if hi is None:return
        path=filedialog.askopenfilename(parent=self.root,filetypes=[('Inventaires','*.csv *.json')])
        if path:self.start('tenant-preview',lambda:self.client.prepare_tenant(name,path,(lo,hi)))
    def load_accounts(self):
        if self.pending or self.closed:return
        self.clear_accounts();self.start('accounts',self.client.list_users)
    def add_account(self):
        if self.pending or self.closed or not self.account_rows:return
        args={k:w.get() for k,w in self.account_fields.items()}
        self.account_fields['password'].delete(0,'end')
        try:new_account(**args,tenants=self.client.tenants)
        except ValueError:
            self.status.configure(text='Compte, rôle, entreprise ou mot de passe invalide (24–128 caractères ASCII).');return
        if args['username'] in self.account_rows:return
        if not messagebox.askyesno('Créer un compte',f"Confirmer {args['username']} : {args['role']} / {args['tenant']} ?",parent=self.root):return
        self.clear_accounts();self.start('account-mutation',lambda:self.client.add_user(**args))
    def revoke_account(self):
        if self.pending or self.closed:return
        selected=self.account_tree.selection()
        row=self.account_rows.get(selected[0]) if selected else None
        if not row or row['role']=='admin' or not row['active']:return
        name=row['username']
        if not messagebox.askyesno('Révoquer le compte',f"Révoquer {name} et ses sessions ? Cette action est irréversible.",parent=self.root):return
        self.clear_accounts();self.start('account-mutation',lambda:self.client.revoke_user(name))
    def progress_display(self,text):
        self.progress_text.configure(state='normal');self.progress_text.delete('1.0','end')
        self.progress_text.insert('1.0',text);self.progress_text.configure(state='disabled')
    def clear_progress(self):
        self.history_rows={};self.history_tenant=None
        for widget in (self.before,self.after):widget.set('');widget.configure(values=())
        self.progress_display('')
    def clear_import(self):
        self.prepared=None;self.import_preview.configure(text='')
    def preview_import(self):
        if self.pending or self.closed:return
        self.clear_import();self.sync()
        tenant=self.tenant.get()
        try:
            lo=int(self.horizon_lo.get());hi=int(self.horizon_hi.get())
            if not 1<=lo<=hi<=1200:raise ValueError('horizon')
        except ValueError:
            self.status.configure(text='Renseigner un horizon valide en mois.');return
        path=filedialog.askopenfilename(parent=self.root,filetypes=[('Inventaires','*.csv *.json')])
        if path:self.start('preview',lambda:self.client.prepare_import(tenant,path,(lo,hi)))
    def save_import(self):
        if self.pending or self.closed or self.prepared is None:return
        p=self.prepared
        if p.tenant!=self.tenant.get():self.clear_import();self.sync();return
        if not messagebox.askyesno('Nouvelle révision','Confirmez les données synthétiques et la création d’une nouvelle révision, y compris toute référence de certificat ou TLS présente. Aucun nouvel essai automatique en cas d’échec.',parent=self.root):return
        if (self.closed or self.closing or self.pending or self.client.token is None
                or self.prepared is not p or self.tenant.get()!=p.tenant
                or self.client.tenants.get(p.tenant)!=p.expected_revision):
            self.clear_import();self.sync();return
        self.clear_import();self.start('save',lambda:self.client.commit_import(p))
    def tenant_changed(self,event=None):
        if self.pending:return
        self.clear_discovery();self.display('');self.clear_progress();self.clear_import();self.sync()
    def export(self):
        if self.pending or self.closed:return
        tenant=self.tenant.get()
        if tenant not in self.client.tenants or self.client.token is None:return
        token=self.client.token;revision=self.client.tenants[tenant]
        if not messagebox.askyesno('Export confidentiel','Le rapport HTML sera en clair, hors de la base chiffrée. Confirmez un dossier local autorisé et des données synthétiques.',parent=self.root):return
        path=filedialog.asksaveasfilename(parent=self.root,defaultextension='.html',filetypes=[('Rapport HTML','*.html')])
        if not path or self.closed or self.closing or self.pending or self.client.token!=token or self.tenant.get()!=tenant or self.client.tenants.get(tenant)!=revision:return
        self.start('export',lambda:self.client.export(tenant,path))
    def history(self):
        if self.pending or self.closed:return
        tenant=self.tenant.get()
        self.clear_progress()
        self.start('history',lambda:self.client.history(tenant))
    def compare(self):
        if self.pending or self.closed:return
        self.progress_display('')
        tenant=self.tenant.get()
        try:
            before=int(self.before.get());after=int(self.after.get())
            if tenant!=self.history_tenant or before>=after or self.history_rows[before]!=self.history_rows[after]:raise ValueError('horizon mismatch')
            horizon=self.history_rows[before]
        except (ValueError,KeyError):
            self.status.configure(text='Choisir deux révisions ordonnées avec le même horizon.');return
        self.start('compare',lambda:self.client.compare(tenant,before,after,horizon))
    def present_progress(self,value):
        lines=[f"Révisions {value['before']} → {value['after']}",'Différences déclarées seulement ; aucune preuve de remédiation ou de conformité.','']
        for k,n in value['delta'].items():
            lines.append(f"{LABELS[k][0]} : {value['counts'][0][k]} → {value['counts'][1][k]} ({n:+d})")
        lines.extend(['',f"Actifs communs : {value['retained']}",'Ajoutés : '+(', '.join(value['added']) or 'aucun'),'Retirés : '+(', '.join(value['removed']) or 'aucun'),'','Changements déclarés :'])
        for k,a,b,x,y in value['changed']:lines.append(f"{k} : {a} → {b} | {x} → {y}")
        self.progress_display('\n'.join(lines))
    def select_asset(self,event=None):
        selected=self.tree.selection()
        row=self.rows.get(selected[0]) if selected else None
        self.detail.configure(text='' if row is None else row['action']+' | Dépendances : '+(', '.join(row['dependencies']) or 'aucune')+' | Marge scénario : '+str(row['margin']))
    def present(self,value,tenant):
        model=dashboard(value,tenant)
        self.display('')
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
        try:
            threading.Thread(target=work,daemon=True).start()
        except Exception:
            self.pending=False
            if kind=='logout':
                # No request was admitted. Clear local session; remote expiry remains fallback.
                self.client.token=None;self.client.tenants={}
                self.clear_session_view()
            self.sync()
            self.status.configure(text='Opération non démarrée. Aucun nouvel essai automatique.')
    def clear_session_view(self):
        self.clear_discovery();self.clear_accounts();self.clear_import();self.clear_progress()
        self.display('');self.tenant.set('');self.tenant.configure(values=())
        for w in (self.horizon_lo,self.horizon_hi,self.password):
            w.configure(state='normal');w.delete(0,'end')
    def login(self):
        if self.pending or self.closed:return
        self.clear_discovery();self.clear_accounts();self.clear_progress();self.clear_import()
        user=self.user.get();password=self.password.get();self.password.delete(0,'end')
        self.display('')
        self.start('login',lambda:self.client.login(user,password))
    def read(self):
        if self.pending or self.closed:return
        tenant=self.tenant.get()
        if self.client.token is None or tenant not in self.client.tenants:return
        self.display('')
        self.start('read',lambda:self.client.read(tenant))
    def logout(self):
        if self.pending or self.closed:return
        self.clear_discovery();self.clear_accounts();self.clear_progress();self.clear_import();self.display('');self.tenant.set('');self.tenant.configure(values=())
        self.start('logout',self.client.logout)
    def schedule_poll(self):
        if not self.closed:self.timer=self.root.after(50,self.poll)
    def poll(self):
        self.timer=None
        if self.closed:return
        try:kind,ok,value=self.results.get_nowait()
        except queue.Empty:pass
        else:
            self.pending=False
            if ok and kind=='login':
                self.tenant.configure(values=value)
                if value:self.tenant.set(value[0])
            if ok and kind=='tenant-preview' and not self.closing:
                p=value
                if messagebox.askyesno('Créer une entreprise',f'Créer {p.tenant}, révision 1, {p.assets} actifs synthétiques ?\nHorizon {p.horizon[0]}–{p.horizon[1]} mois\nSHA-256 : {p.sha256}',parent=self.root):
                    self.clear_accounts();self.start('tenant-create',lambda:self.client.commit_import(p));return self.schedule_poll()
            if kind=='tenant-create':
                self.clear_accounts();self.clear_progress();self.clear_import();self.display('')
                self.tenant.configure(values=tuple(self.client.tenants));self.tenant.set('')
                if ok:
                    self.status.configure(text='Entreprise créée. Recharger les utilisateurs pour attribuer les accès.')
            if kind=='tls':
                if ok and self.scope_current(self.tls_scope):
                    try:self.present_tls(value)
                    except (ValueError,TypeError,KeyError):self.clear_tls();ok=False
                else:self.clear_tls();ok=False
            if kind=='discovery':
                if ok and self.scope_current(self.discovery_scope):self.present_discovery(value)
                else:self.clear_discovery();ok=False
            if ok and kind=='accounts':
                self.account_rows=value
                for name,row in value.items():
                    self.account_tree.insert('','end',iid=name,values=(name,row['role'],row['tenant'] or 'Toutes','Actif' if row['active'] else 'Révoqué'))
            if kind=='account-mutation':
                self.clear_accounts()
                if self.client.token is None:
                    self.clear_import();self.clear_progress();self.display('');self.tenant.set('');self.tenant.configure(values=())
            if ok and kind=='tls-draft' and not self.closing and value.tenant==self.tenant.get():
                self.prepared=value
                self.import_preview.configure(text=f'{value.tenant} — {value.assets} actifs | Révision {value.expected_revision} → {value.expected_revision+1}\nSHA-256 : {value.sha256}\nActif TLS déclaré, référence SHA-256 incluse. Aucun enregistrement effectué.')
                self.tabs.select(3)
            if ok and kind=='discovery-draft' and not self.closing and value.tenant==self.tenant.get():
                self.prepared=value
                self.import_preview.configure(text=f'{value.tenant} — {value.assets} actifs | Révision {value.expected_revision} → {value.expected_revision+1}\nSHA-256 : {value.sha256}\nAjout déclaré manuellement ; empreinte incluse. Aucun enregistrement effectué.')
                self.tabs.select(3)
            if ok and kind=='preview' and not self.closing and value.tenant==self.tenant.get():
                self.prepared=value
                self.import_preview.configure(text=f"{value.tenant} — {value.assets} actifs | Révision {value.expected_revision} → {value.expected_revision+1} | Horizon {value.horizon[0]}–{value.horizon[1]} mois\nSHA-256 : {value.sha256}\nAucune donnée envoyée au serveur.")
            if kind=='save':
                self.clear_import();self.clear_progress();self.display('')
                if self.client.token is None:
                    self.tenant.set('');self.tenant.configure(values=())
            if ok and kind=='history':
                self.history_rows=value;self.history_tenant=self.tenant.get()
                revisions=tuple(str(r) for r in sorted(value))
                for widget in (self.before,self.after):widget.configure(values=revisions)
                if revisions:self.before.set(revisions[0]);self.after.set(revisions[-1])
                self.progress_display(f'{len(revisions)} révision(s). Choisir deux révisions avec le même horizon.')
            if ok and kind=='compare':self.present_progress(value)
            if ok and kind=='read':
                try:self.present(value,self.tenant.get())
                except Exception:self.display('');ok=False
            self.status.configure(text=('Déconnecté' if kind=='logout' else 'Opération terminée') if ok else 'Opération refusée ou interrompue')
            if kind=='save':
                self.status.configure(text=f'Nouvelle révision {value} enregistrée.' if ok else 'Enregistrement non confirmé. Reconnectez-vous et vérifiez l’historique avant tout nouvel essai.')
            if kind=='tenant-create':
                self.status.configure(text='Entreprise créée, révision 1. Recharger les utilisateurs.' if ok else 'Création non confirmée. Reconnectez-vous et vérifiez les entreprises avant tout nouvel essai.')
            if kind=='account-mutation':
                self.status.configure(text='Modification confirmée. Recharger les utilisateurs.' if ok else 'Modification non confirmée. Reconnectez-vous et vérifiez le registre avant tout nouvel essai.')
            if self.client.token is None:self.clear_session_view()
            self.sync()
        if self.closing and not self.pending:
            self.close()
            if self.closed:return
        self.timer=self.root.after(50,self.poll)
    def close(self):
        self.closing=True
        # Never race logout with an in-flight call. Expiring server token is the fallback.
        if self.pending:
            self.status.configure(text='Opération en cours — fermeture après achèvement')
            return
        if self.client.token is not None:
            self.logout()
            if self.pending or self.client.token is not None:return
        self.closed=True;self.clear_discovery();self.clear_accounts();self.clear_import();self.clear_progress();self.display('');self.password.delete(0,'end');self.root.destroy()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--pipe',required=True);p.add_argument('--owner-sid',required=True)
    p.add_argument('--synthetic-only',action='store_true',required=True)
    a=p.parse_args()
    root=tk.Tk();Desktop(root,Client(a.pipe,a.owner_sid));root.mainloop()
if __name__=='__main__':main()
