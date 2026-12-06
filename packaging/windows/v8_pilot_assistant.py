"""Experimental pilot assistant: temporary I/O and synthetic removal only."""
from pathlib import Path
import tkinter as tk
from tkinter import messagebox, ttk

from v8_install_assistant import Assistant
from v8_scratch_permissions import check_scratch
from v8_stage_lab import rehearse as stage_packages
from v8_uninstall_lab import rehearse as remove_packages


class PilotAssistant(Assistant):
    def __init__(self, root, scratch=check_scratch, stage=stage_packages, removal=remove_packages):
        self.scratch, self.removal = scratch, removal
        self.removal_result = None
        self.scratch_result = None
        super().__init__(root, stage=lambda *paths: self.checked_stage(stage, *paths))
        root.geometry('800x730')
        panel = ttk.Frame(root, padding=(20, 0, 20, 12))
        panel.pack(fill='x')
        ttk.Button(panel, text='Tester les permissions temporaires', command=self.run_scratch).pack(anchor='w')
        self.scratch_status = ttk.Label(panel, wraplength=740)
        self.scratch_status.pack(anchor='w', pady=4)
        self.remove_button = ttk.Button(panel, text='Simuler la désinstallation (laboratoire)', command=self.run_removal, state='disabled')
        self.remove_button.pack(anchor='w')
        self.remove_status = ttk.Label(panel, wraplength=740)
        self.remove_status.pack(anchor='w', pady=4)

    def invalidate(self, *args):
        super().invalidate(*args)
        self.clear_removal()

    def clear_removal(self):
        self.removal_result = None
        if hasattr(self, 'remove_button'):
            self.remove_button.configure(state='disabled')
            self.remove_status.configure(text='Préparation temporaire requise.')

    def checked_scratch(self):
        self.scratch_result = None
        result = self.scratch()
        if (result.get('schema') != 'qryptpath-scratch-permissions-1'
                or result.get('temporary_create_read_delete_verified') is not True
                or result.get('cleanup_confirmed') is not True
                or any(result.get(k) is not False for k in ('installation_permissions_verified', 'windows_acl_verified', 'service_registration_authorized', 'installation_authorized'))):
            raise ValueError('invalid scratch evidence')
        self.scratch_result = result
        self.scratch_status.configure(text='Écriture temporaire et nettoyage confirmés ; ACL Windows non qualifiées.')

    def run_scratch(self):
        if not messagebox.askyesno('Permissions temporaires', 'Créer puis supprimer un fichier de test sans modifier les permissions système ?', parent=self.root):
            return
        try:
            self.checked_scratch()
        except Exception:
            self.invalidate()
            self.scratch_status.configure(text='Test temporaire refusé ou nettoyage non confirmé.')

    def checked_stage(self, stage, *paths):
        self.checked_scratch()
        return stage(*paths)

    def run_stage(self):
        self.clear_removal()
        super().run_stage()
        if self.stage_result is not None:
            self.remove_button.configure(state='normal')

    def run_removal(self):
        if self.result is None or self.stage_result is None:
            return
        selected = tuple(v.get() for v in self.paths.values())
        previous, staged = self.result, self.stage_result
        self.clear_removal()
        if not messagebox.askyesno('Simulation de désinstallation', 'Tester uniquement une copie temporaire et huit fichiers fictifs ? Aucune installation existante ne sera touchée.', parent=self.root):
            if self.result is previous and self.stage_result is staged:
                self.remove_button.configure(state='normal')
            return
        if self.result is not previous or self.stage_result is not staged or selected != tuple(v.get() for v in self.paths.values()):
            self.invalidate()
            return
        try:
            if not self.run_environment():
                raise OSError('environment refused')
            self.checked_scratch()
            result = self.removal(*(Path(p) for p in selected))
            if (result.get('schema') != 'qryptpath-uninstall-rehearsal-1'
                    or result.get('removed_package_files') != {'client': 73, 'server': 92}
                    or result.get('synthetic_data_preserved') != 8
                    or result.get('lab_cleanup_confirmed') is not True
                    or any(result.get(k) is not False for k in ('real_uninstall_authorized', 'windows_service_touched', 'actual_customer_data_accessed', 'executed_binaries'))):
                raise ValueError('invalid removal evidence')
        except Exception:
            self.invalidate()
            self.remove_status.configure(text='Simulation refusée ou nettoyage non confirmé. Aucune désinstallation réelle autorisée.')
            return
        self.removal_result = result
        self.remove_button.configure(state='normal')
        self.remove_status.configure(text='165 fichiers logiciels retirés du laboratoire ; 8 fichiers fictifs préservés avant nettoyage final. Désinstallation réelle non autorisée.')


def main():
    root = tk.Tk()
    PilotAssistant(root)
    root.mainloop()


if __name__ == '__main__':
    main()
