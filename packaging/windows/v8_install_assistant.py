"""Graphical admission and temporary rehearsal; never installs or launches packages."""
import tempfile
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path
from v8_install_preflight import preflight
from v8_stage_lab import rehearse
from v8_environment_probe import probe, MIN_FREE


class Assistant:
    def __init__(self, root, verify=preflight, stage=rehearse, environment=probe):
        self.root, self.verify, self.stage = root, verify, stage
        self.environment = environment
        self.result = None
        root.title('QryptPath MSP — Préparation expérimentale')
        root.geometry('760x560')
        frame = ttk.Frame(root, padding=20)
        frame.pack(fill='both', expand=True)
        ttk.Label(frame, text='Vérification avant installation', font=('TkDefaultFont', 16, 'bold')).pack(anchor='w')
        ttk.Label(frame, text='Archives originales uniquement. Aucun programme exécuté.', wraplength=680).pack(anchor='w', pady=8)
        self.paths = {}
        for role, label in [('client', 'Client Windows V8'), ('server', 'Serveur SQLCipher V7')]:
            row = ttk.Frame(frame)
            row.pack(fill='x', pady=6)
            ttk.Label(row, text=label, width=25).pack(side='left')
            value = tk.StringVar(root)
            self.paths[role] = value
            ttk.Entry(row, textvariable=value, state='readonly').pack(side='left', fill='x', expand=True)
            ttk.Button(row, text='Choisir ZIP', command=lambda r=role: self.choose(r)).pack(side='left', padx=6)
            value.trace_add('write', self.invalidate)
        self.check = ttk.Button(frame, text='Vérifier les archives', command=self.run)
        self.check.pack(anchor='w', pady=8)
        self.rehearsal = ttk.Button(frame, text="Tester la préparation temporaire", command=self.run_stage)
        self.rehearsal.pack(anchor="w", pady=6)
        ttk.Button(frame, text="Diagnostiquer l’environnement", command=self.run_environment).pack(anchor="w", pady=6)
        self.environment_status = ttk.Label(frame, wraplength=680)
        self.environment_status.pack(anchor="w", pady=4)
        self.status = ttk.Label(frame, wraplength=680)
        self.status.pack(anchor='w', pady=8)
        ttk.Label(frame, text='Installation bloquée : qualification Windows native, interopérabilité et droits de redistribution à finaliser.', wraplength=680).pack(anchor='w', pady=8)
        self.invalidate()

    def invalidate(self, *args):
        self.result = None
        self.stage_result = None
        self.rehearsal.configure(state="disabled")
        ready = all(v.get() for v in self.paths.values())
        self.check.configure(state='normal' if ready else 'disabled')
        self.status.configure(text='Archives à vérifier.' if ready else 'Sélectionnez les deux archives.')

    def choose(self, role):
        path = filedialog.askopenfilename(parent=self.root, filetypes=[('Archives ZIP', '*.zip')])
        if path:
            self.paths[role].set(path)

    def run(self):
        self.invalidate()
        if not all(v.get() for v in self.paths.values()):
            return
        try:
            result = self.verify(Path(self.paths['client'].get()), Path(self.paths['server'].get()))
            if result.get('installation_authorized') is not False or result.get('executed') is not False or result.get('status') != 'blocked-pending-qualification':
                raise ValueError('unexpected preflight state')
            counts = [p['files'] for p in result['packages']]
            if counts != [73, 92] or any(p['integrity'] != 'verified' for p in result['packages']):
                raise ValueError('incomplete package evidence')
        except Exception:
            self.status.configure(text='Vérification refusée. Aucune installation effectuée.')
            return
        self.result = result
        self.rehearsal.configure(state="normal")
        self.status.configure(text='Intégrité confirmée : 73 fichiers client + 92 serveur. Installation non autorisée.')


    def run_environment(self):
        try:
            result = self.environment(Path(tempfile.gettempdir()))
            free = result["scratch_free_bytes"]
            if (result.get("schema") != "qryptpath-environment-probe-1"
                    or result.get("installation_authorized") is not False
                    or type(free) is not int or free < 0
                    or result.get("scratch_min_bytes") != MIN_FREE
                    or result.get("scratch_space_sufficient") is not (free >= MIN_FREE)):
                raise ValueError("invalid environment evidence")
            platform_label = "Windows x64 candidat" if result["windows_x64_candidate"] is True else "Plateforme hors cible ou non confirmée"
            space_label = "suffisant" if free >= MIN_FREE else "insuffisant"
            self.environment_status.configure(text=f"{platform_label} ; espace temporaire {space_label} ({free // 1048576} Mio libres). Permissions non qualifiées. Installation bloquée.")
        except Exception:
            self.environment_status.configure(text="Diagnostic refusé ou indisponible. Installation bloquée.")
            return False
        return free >= MIN_FREE

    def run_stage(self):
        if self.result is None:
            return
        selected = tuple(v.get() for v in self.paths.values())
        previous = self.result
        self.stage_result = None
        if not messagebox.askyesno('Préparation temporaire',
                'Extraire les deux archives dans un dossier temporaire puis supprimer les fichiers extraits ? Aucun exécutable lancé.', parent=self.root):
            return
        if self.result is not previous or selected != tuple(v.get() for v in self.paths.values()):
            self.invalidate()
            return
        if not self.run_environment():
            self.invalidate()
            self.status.configure(text='Préparation refusée : espace temporaire ou diagnostic insuffisant.')
            return
        self.rehearsal.configure(state='disabled')
        try:
            result = self.stage(*(Path(p) for p in selected))
            if (result.get('schema') != 'qryptpath-stage-rehearsal-1'
                    or result.get('files') != {'client': 73, 'server': 92}
                    or result.get('cleanup_confirmed') is not True
                    or result.get('installation_authorized') is not False
                    or result.get('executed') is not False):
                raise ValueError('incomplete rehearsal evidence')
        except Exception:
            self.invalidate()
            self.status.configure(text='Préparation refusée ou interrompue. Nettoyage non confirmé par l’assistant. Aucune installation autorisée.')
            return
        self.stage_result = result
        self.rehearsal.configure(state='normal')
        self.status.configure(text='165 fichiers préparés et vérifiés ; nettoyage confirmé. Installation non autorisée.')


def main():
    root = tk.Tk()
    Assistant(root)
    root.mainloop()


if __name__ == '__main__':
    main()
