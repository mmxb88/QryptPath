# QryptPath PRODUCT-CONSOLIDATION-03 — distribution admission

**Non admissible à la distribution.** Révision témoin : `b48061dee7b9ee8b5487721af21ef9fb6fa0349d`, branche `review/product-consolidation-02`, [run 49173089265](https://github.com/mmxb88/QryptPath/actions/runs/49173089265). GitHub confirme quatre jobs réussis (Windows, Linux et les deux runners de transfert). Ce résultat ne qualifie ni l’installateur, ni le runtime emballé, ni l’accessibilité.

## Entrées effectivement épinglées

Les cinq roues du banc Windows x64 CPython 3.12 sont dans `qpc3-windows-review-inputs.json`. Les cinq noms et SHA-256 concordent entre le workflow et le registre officiel de leurs versions. Ce ne sont pas des roues CPython 3.14 ; ne jamais les glisser dans le runtime historique et ne pas déduire une compatibilité à partir du seul nom du paquet. ReportLab déclare Pillow et charset-normalizer pour ce chemin; pypdf sert aux assertions PDF et ne doit pas être installé avec le produit sans justification nouvelle. Les dépendances réellement embarquées peuvent être plus longues que les dépendances Python déclarées.

- `sqlcipher3` : pas d’expression de licence déclarée par le registre pour cette version. Inventorier séparément le liant Python et ses binaires, SQLCipher, SQLite et le fournisseur cryptographique inclus ou lié. Lire notices et droits du binaire exact; ne pas attribuer la licence de la source à une DLL non inventoriée.
- ReportLab déclare une licence BSD dans ses métadonnées; ne pas inventer un identifiant SPDX précis sans examiner le texte de licence. Examiner aussi les polices, ascendants et notices inclus.
- Pillow déclare MIT-CMU. Examiner les notices des bibliothèques liées ou embarquées, formats image et dépendances natives.
- charset-normalizer déclare MIT dans les métadonnées historiques ; relire le texte de la roue. pypdf déclare BSD-3-Clause et reste test-only.
- Runtime à figer par lot : édition CPython exacte, Tcl/Tk, OpenSSL ou autre fournisseur, composants SQLCipher/SQLite, bibliothèques natives, lanceur et prérequis VC++. Ne pas reprendre les DLL CRT historiques sans dossier fournisseur/licence et droit de redistribution. Un runtime Microsoft officiel comme prérequis est distinct de son embarquement dans notre paquet. [Règles Microsoft de redistribution](https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files).

## Parcours reproductible et preuves

1. Créer deux espaces Windows x64 jetables et virgins, comptes ordinaires, en lecture seule sur les sources. Construire deux fois le même commit signé ou vérifié, même compilateur, mêmes roues référencées localement et mêmes options ; ne télécharger aucune dépendance flottante pendant la construction. Produire le manifeste exact des **fichiers réellement emballés** avec SHA-256, taille, source, version, licence et destination. Distinguer le digest du paquet non signé, du paquet signé et du fichier téléchargé après éventuelle publication.
2. Avant assemblage: `python -B qpc3_distribution_gate.py --lock qpc3-windows-review-inputs.json --wheelhouse X:\wheelhouse`. Le contrôleur vérifie les digests, l’identité METADATA et les listes de notices/binaires des roues. Il n’installe rien. Son JSON est **un inventaire d’entrées**, pas le SBOM final ni une permission de redistribution. Toute roue absente ou non conforme arrête le contrôle.
3. Construire le SBOM CycloneDX 1.6 à partir du manifeste de paquet, avec composants, hachages, `bom-ref`, dépendances réelles et versions ; inclure runtimes, exécutables, composants natifs et notices. Vérifier la couverture fichier-à-composant, refermer le graphe, valider contre le schéma officiel, effectuer le scan des avis des versions exactes, puis confirmer manuellement les droits restants. Aucune différence de charge utile non expliquée entre deux constructions n’est admissible. Les fichiers, journaux et provenance sont signés séparément de la base utilisateur. [Format CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/).
4. Vérifier sur machine vierge avec/sans prérequis et sous un compte standard : erreur compréhensible lorsque le runtime manque, première ouverture sans terminal, inventaire consenti et export uniquement après confirmation. Mise à niveau, échec en cours d’installation, retour arrière, désinstallation et restauration dans **une nouvelle copie** ; conserver base active, dossiers, données et liaison DPAPI. La récupération portable doit être bloquée à chaque étape. Cas de non-démarrage ou vérification négative : ne pas abaisser SmartScreen, Defender, UAC, ACL ni l’isolement.
5. Authenticode : sur une copie approuvée du paquet, utiliser une identité éditeur et clé non exportable approuvées (aucun achat ici), SHA-256 pour le fichier et RFC 3161 avec SHA-256 pour le timestamp. Vérifier sous stratégie Authenticode via `signtool verify /pa /all /tw /v <setup>` et contrôler séparément l’identité/publisher attendus, le timestamp, la chaîne/révocation et le code de sortie. Une preuve SHA-256 seule n’est ni une signature d’éditeur ni une réputation SmartScreen. Un binaire non signé reste strictement interne ; aucun réemploi de la signature ou identité historique. [SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool).

## Première ouverture, Narrateur et affichage réel

Matrice minimale : Windows x64 natif autorisé, Narrateur FR puis EN, mise à l’échelle système 100 %, 150 %, 200 %, navigation sans souris à chaque combinaison ; vérifier au moins 1280×720 et 1920×1080, contraste et taille de police par défaut. Capturer version de Windows, résolution et réglage système effectif, langue, commit et empreinte du Setup. Un redimensionnement Tk ou zoom d’une fenêtre ne remplace pas le réglage Windows. Un test automatisé de parcours clavier ne prouve pas que le Narrateur annonce un champ.

Sur une première ouverture, réussir au clavier : choix de langue, décision de consentement ou refus, analyse locale fictive, bilan (observé/inconnu), navigation vers avis et preuves, rapport FR et EN avec ou sans annexe, annulation sans fichier puis export explicite, sauvegarde guidée et restauration vers une nouvelle copie sans activation. Vérifier ordre Tab/Shift+Tab, focus visible, libellé/nom/rôle/état annoncés effectivement, messages d’erreur et progression, retour du focus après dialogue, absence de piège, chevauchement ou coupure, accès et retour aux commandes sans jeton, clé, DB, terminal ou écran de code. Refuser toute affirmation PDF/UA sans test dédié. [Guide Narrateur](https://support.microsoft.com/en-us/windows/complete-guide-to-narrator-e4397a0d-ef4f-b386-d8ae-c172f109bdb1).

Mesurer sur participants volontaires (jeu strictement fictif, aucune télémétrie ni capture personnelle) : tâches et réponses correctes, temps médian par tâche, erreurs et interventions manuelles, comparaison avec/sans QryptPath au même périmètre et ordre contrebalancé. Ne pas appeler un essai de laboratoire ou une cible de cinq minutes une mesure humaine.

**À produire encore** : charge utile construite avec runtime épinglé, noms/versions/licences natifs, SBOM du paquet réel, validation de droits, signature et essai natif complet. Ce dossier n’autorise aucune publication. RC02, af3ca15, Product Hunt et le relais restent inchangés.

## Contrôle des octets de cinq roues (mise à jour RC de revue)

Les cinq roues Windows du banc ont ensuite été téléchargées depuis PyPI
dans le cloud et le contrôleur a revérifié leurs SHA-256, identités
METADATA, CRC et membres natifs/notices, sans les installer ni les
redistribuer. Ce résultat ne couvre ni la licence du futur emballage
ni le SBOM de sa charge utile. Le manifeste machine du contrôle
est joint aux preuves, pas une admission de distribution.
