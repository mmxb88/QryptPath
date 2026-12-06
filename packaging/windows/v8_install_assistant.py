"""Read-only graphical admission assistant; never installs or launches packages."""
import tkinter as tk
from tkinter import filedialog, ttk
from pathlib import Path
from v8_install_preflight import preflight


class Assistant:
    def __init__(self, root, verify=preflight):
        self.root, self.verify = root, verify
        self.result = None
        root.title('QryptPath MSP — Préparation expérimentale')
        root.geometry('760x440')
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
        self.status = ttk.Label(frame, wraplength=680)
        self.status.pack(anchor='w', pady=8)
        ttk.Label(frame, text='Installation bloquée : qualification Windows native, interopérabilité et droits de redistribution à finaliser.', wraplength=680).pack(anchor='w', pady=8)
        self.invalidate()

    def invalidate(self, *args):
        self.result = None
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
        self.status.configure(text='Intégrité confirmée : 73 fichiers client + 92 serveur. Installation non autorisée.')


def main():
    root = tk.Tk()
    Assistant(root)
    root.mainloop()


if __name__ == '__main__':
    main()
