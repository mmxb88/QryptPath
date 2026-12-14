# QryptPath C07 : reproductibilité du paquet Windows (candidat de revue)

## Baseline admise et problème corrigé

Révision C06 : `c70f9efb30c8bd470a4400905a2bb817a4662543`. Le recoupement de
deux SBOM C06 constate 2 743 fichiers identiques sur 2 748. Les cinq écarts
étaient uniquement les deux lanceurs console générés par pip, les deux
fichiers `RECORD` propriétaires et le manifeste de l'ensemble. Les
lanceurs concernés sont `vendor/bin/cffi-gen-src.exe` (cffi 2.1.1) et
`vendor/bin/normalizer.exe` (charset-normalizer 3.5.3). Le parcours Desktop
importe les bibliothèques, mais ne lance pas ces commandes ; le démarrage
utilise le Python embarqué en mode isolé. Les archives et SHA de C06 ne sont
pas modifiés.

Preuve auxiliaire Linux préexistante : deux installations hors ligne des
roues exactes Linux cffi/charset-normalizer dans deux environnements jetables
ont reproduit le caractère dépendant du chemin de l'interpréteur des lanceurs
console générés. Les deux `RECORD` ne différaient que par le hash ou la taille
du lanceur concerné. Les 56 fichiers restants concordaient après retrait ciblé.
Ce n'est ni le paquet Windows, ni la vérification d'Inno Setup.

## Intégration

1. Assembler vers une destination jetable neuve.
2. Installer les versions exactes avec pip, `--require-hashes --no-deps
   --only-binary=:all: --no-compile`.
3. Avant `--seal`, exécuter
   `py -3.12 distribution/normalize_vendor_consol07.py <payload>`.
   Il vérifie l'unicité et le propriétaire des deux lignes, le SHA-256 et la
   taille des lanceurs, ainsi que l'absence de liens ou de redirections sur les
   chemins touchés. Les lignes restantes de `RECORD` sont conservées octet
   pour octet. Ne sont retirés ni les modules Python/natifs, ni leurs licences,
   ni leurs métadonnées source. Le moindre échec invalide la zone de
   préparation ; ne pas sceller une zone partiellement modifiée ou la réutiliser.
4. Sceller, publier les empreintes d'admission internes, régénérer le SBOM
   de la charge livrée. Ne jamais réutiliser un SBOM C06 pour C07.
5. Sur runner Windows jetable autorisé, utiliser
   `distribution/qualify_reproducibility_consol07.ps1` avec la première charge
   assemblée, scellée, `ISCC.exe` provenant de la chaîne épinglée et validée,
   et la version exacte. Si le nom et la recette Inno changent, passer
   `-Installer` et `-ExeName`. Le second assemblage utilise un autre chemin.
6. Vérifier deux résultats séparés, `PAYLOAD_REPRODUCIBLE` (manifestes
   SHA-256 identiques après vérification de toutes les entrées) et
   `UNSIGNED_SETUP_REPRODUCIBLE` (comparaison de l'EXE brut effectivement
   dépourvu d'Authenticode, reconstruit depuis chacun des répertoires).
   Conserver les deux valeurs brutes, les versions Python/pip, le SHA-256
   du compilateur et le journal. Ne pas masquer un écart de l'EXE en
   normalisant son en-tête ou par la comparaison des seuls fichiers extraits.

## Preuves exécutées et limites

- Huit tests synthétiques effectués sous Linux/CPython 3.12 couvrent retrait
  exact sans retoucher les autres lignes, digest erroné, propriétaire erroné,
  propriétaire non unique, chemin non reconnu, arbre déjà scellé, fichier
  manquant et lien physique sur un fichier RECORD.
- Le script PowerShell et les recettes Windows n'ont pas été exécutés sur
  Linux. La preuve est à compléter sur un runner natif Windows x64 autorisé, de
  préférence sur deux runners vierges avec les mêmes versions épinglées.
- Une concordance sur un runner outil/processus identiques ne couvre pas
  toutes les images Windows, versions ou architectures. La reproductibilité
  Authenticode, la confiance éditeur et les droits de redistribution restent
  indépendants de la comparaison SHA-256.
