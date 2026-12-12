# Dashboard R6 — navigation au clavier et fiabilité des rapports

Continuité de R5, en lecture seule et hors ligne. Aucune modification du runtime
ni du profil d’installation.

- Ctrl+F ouvre le filtre d’inventaire ; Ctrl+E ouvre les rapports ; F5 relit le registre ;
  Alt+Flèche haut/bas change la section. Échap efface le filtre quand il a le focus.
- Les boutons de navigation et les tableaux ont des noms d’accessibilité bilingues.
  L’état courant est indiqué dans la description de la section active. Cela ne
  constitue pas un audit de lecteur d’écran ni une certification d’accessibilité.
- Filtres cumulables : texte libre, taille exacte (bits:2048), revue PQ
  (pq:oui/pq:yes, pq:non/pq:no). Les directives mal formées ne produisent aucun résultat.
- L’export vérifie le total des groupes, la chronologie et l’absence de comparaisons
  pour les collectes incomplètes. La projection ne retient que les champs explicitement
  autorisés. L’écriture se fait dans un fichier temporaire voisin ; le déplacement
  Windows refuse un conflit sans jamais écraser la cible.
- Les observations crypto ne démontrent pas une exploitation ni un ordre de
  migration métier. CBOM et PDF ne sont pas ajoutés par ce lot.

Compilation Windows : reprendre la commande R5 et ajouter DashboardR6Access.cs à
la liste des sources. L’essai --smoke vérifie le routage de commandes par l’interface,
les noms d’accessibilité, les filtres, la génération depuis le registre, la persistance
d’un fichier synthétique, la protection contre l’écrasement et l’échappement de sortie.
Aucune frappe réelle, aucun lecteur d’écran ou enregistrement par boîte de dialogue
n’est simulé comme qualifié.
