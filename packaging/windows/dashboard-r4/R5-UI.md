# Dashboard R5 — interface Windows locale

Ce lot remplace la vue unique de R4 par 14 sections bilingues. Il conserve le lecteur
authentifié R3, le venv Windows et le mode hors ligne. Il ne constitue pas un installateur
autonome. La navigation, les contrôles de langue/thème et les exports n’ouvrent aucune
connexion. Le planificateur demeure consulté en lecture seule.

## Sections et limites

- Vue d’ensemble, inventaire, historique et certificats : données réelles du dernier inventaire
  complet. Les dates sont en UTC. « Non réobservé » ne prouve pas un retrait.
- Certificats et migration post-quantique : distinguent observation, signal et risque potentiel.
  Pas d’exploitabilité démontrée, de score ou de priorité métier dérivée du seul algorithme.
- SSH/TLS/OpenSSL/Schannel/bibliothèques : non mesurés dans ce registre. MSP : non connecté.
- Rapports : fichiers locaux JSON, CSV et HTML sans identités ni empreintes unitaires. Un export
  requiert une lecture récente sans erreur et n’écrase aucun fichier. Le CSV regroupe
  algorithmes/tailles ; le JSON et le HTML incluent un historique. CBOM et PDF non intégrés.
- Abonnement : affichage hors ligne des tarifs confirmés dans la demande ; ni paiement, ni
  statut individuel, ni intégration commerciale.

## Construction et vérification

Compiler les deux fichiers C# depuis le dossier commun (Framework 4.8.1, x64) :
    csc /target:winexe /platform:x64 /optimize+ /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll "/out:QryptPath Dashboard R5.exe" Dashboard.cs DashboardR5Workspace.cs

L’option --smoke PATH (fichier qui n’existe pas) ouvre une fenêtre sans prise de focus,
lit le registre autorisé, vérifie aussi les sections et la sérialisation des trois formats,
puis ferme la fenêtre. Elle ne remplace pas une qualification de l’enregistrement via la
boîte de dialogue ni un test de déploiement.
