# Dashboard R8 — exports CBOM et PDF

Les deux exports sont dans Rapports et exports, en français et en anglais. Les
deux exigent une lecture réussie du registre authentifié. Aucune écriture dans le
registre et aucune connexion. Le chemin de sortie est choisi explicitement et
un fichier existant n’est jamais écrasé.

- **CBOM 1.6** : une confirmation annule ou autorise un seul appel au lecteur
  empaqueté (interpréteur vérifié par empreinte, aucun shell). Le module est
  offline_inventory_cbom_r8, avec --approved-local-export et mode isolé. Le
  résultat alimente le fichier seulement après validation de l’enveloppe et du
  format. La validation complète par schéma CycloneDX appartient au backend :
  le contrôle UI n’est ni un validateur de schéma, ni une certification.
- **PDF** : page A4 locale de synthèse à partir du dernier registre complet,
  des groupes (au plus douze) et de l’historique visible. Aucun nom, numéro de
  série, identifiant ou empreinte de certificat. Aucun script, formulaire,
  réseau ou bibliothèque additionnelle. Non qualifié PDF/A, signature ou
  accessibilité des lecteurs PDF.

Compiler Dashboard.cs et les quatre sources DashboardR5Workspace.cs,
DashboardR6Access.cs, DashboardR7Summary.cs et DashboardR8Exports.cs. Le pilote
d’installation adapte seulement le chemin et l’empreinte de Python et la route
de lecture de la fenêtre. --smoke vérifie le PDF et le refus d’écrasement
à côté de la preuve ; le CBOM y est testé uniquement par une enveloppe fictive.
