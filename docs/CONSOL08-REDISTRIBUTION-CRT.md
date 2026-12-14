# QryptPath C08 · admission redistribution et CRT (sans publication)

Référence : paquet de revue C07 et roues verrouillées de Consolidation 06/07.
Ne pas transposer cette matrice à RC02, af3ca15 ou à une charge C08 différente.
Ce dossier d'ingénierie n'est pas un avis juridique.

| Élément exact | Ce qui est établi | Travail d'admission restant |
|---|---|---|
| charset-normalizer 3.5.3, roue SHA-256 `96e268b0cbda016ac519513294fcd17032264085b600abaac58b93049477e132` | Le `METADATA` interne indique **License: MIT**, et l'artefact livre `licenses/LICENSE` portant MIT. Sur [la fiche de cette version](https://pypi.org/project/charset-normalizer/3.5.3/), « 0BSD » appartient à la colonne de comparaison *Chardet*, pas au paquet livré. | Coder MIT comme conclusion déduite de la roue exacte, en conservant la notice et son empreinte. Un champ SPDX moderne absent n'est pas un conflit de licence. |
| ReportLab 4.4.9, roue SHA-256 `68e2d103ae8041a37714e8896ec9b79a1c1e911d68c3bd2ea17546568cf17bfd` | Le moteur porte une notice BSD à trois clauses dans la roue. Bitstream Vera possède sa propre notice. DarkGarden porte une licence GPL-2.0-or-later, avec exception pour l'incorporation dans les **documents**, qui ne vaut pas automatiquement pour la redistribution de la police elle-même dans un installateur. | Option C08 : exclure la famille DarkGarden **au complet** avant scellage; continuer à distribuer les notices de ReportLab et de Vera. Conserver roue et notices originelles comme preuves privées; ne pas redistribuer la roue intacte dans le Setup. Requalifier le PDF installé sous Windows, le SBOM et les deux constructions avant admission. |
| Wrapper sqlcipher3 0.6.5, roue Windows CP312 SHA-256 `51a0aa43147bdc8b7d429564bfdf8efaebc3a616b221f704dfd507645767490d` | La notice exacte du wrapper est de type zlib (Gerhard Häring 2004–2007). La roue ne contient qu'un natif `_sqlite3.cp312-win_amd64.pyd` SHA-256 `9849427bfd9c297aa64417f240d6ecee52ebe12e05712866a5b2f09bc44a0fd7`; la [fiche amont](https://pypi.org/project/sqlcipher3/0.6.5/) documente SQLCipher lié statiquement. Le fichier contient les chaînes `4.20.0`, `OpenSSL 3.6.0 1 Oct 2025`, et un identifiant SQLite 2026-10-16. C07 a observé le chargement de ce même fichier par QryptPath. | Les chaînes ne démontrent ni configuration d'édition, ni identité de construction. Sous Windows autorisé : relever SQLite `sqlite_version()`/`sqlite_source_id()`, SQLCipher `cipher_version`/`cipher_provider`/`cipher_provider_version`, extension chargée et son SHA. Rapprocher l'archive de build et les sources exactes. Ajouter notice [SQLCipher Community BSD-3-Clause](https://github.com/sqlcipher/sqlcipher) si l'édition est confirmée, [SQLite interne](https://github.com/sqlcipher/sqlcipher/blob/master/SQLITE_LICENSE.md) et [OpenSSL Apache-2.0](https://github.com/openssl/openssl/blob/openssl-3.6.0/LICENSE.txt) avec notices annexes effectivement pertinentes. Le fichier LICENSE du wrapper ne remplace pas ceux-ci. |
| OpenSSL intégré potentiellement obsolète | La [liste de sécurité OpenSSL 3.6](https://openssl-library.org/news/vulnerabilities-3.6/) liste des correctifs postérieurs à 3.6.0. La bibliothèque statique reste distincte de la DLL crypto livrée par CPython et de celle intégrée à `cryptography`. | Geler une roue admissible maintenue avec provenance, qualification et analyse d'applicabilité des avis. N'affirmer ni exploitabilité ni absence de risque à partir d'une chaîne binaire. Ne pas simplement mettre à jour la DLL de CPython; elle ne remplace pas les composants embarqués. Retester ouverture d'espace, intégrité, refus de clé erronée, accès inter-organisations, restauration et reprise. |
| Inno Setup 6.7.4 et runners | C07 épingle et contrôle le téléchargement du compilateur et sa signature Authenticode; ce contrôle ne signe pas le Setup QryptPath. La [licence exacte 6.7.4](https://raw.githubusercontent.com/jrsoftware/issrc/is-6_7_4/license.txt) accorde l'usage commercial avec ses conditions de notices et d'attribution; le fournisseur [demande l'achat aux utilisateurs commerciaux](https://jrsoftware.org/inno-setup/purchase), y compris sa règle de comptage CI pour ses licences commerciales. | Préserver les mentions originales du stub et de l'uninstaller, recenser les composants de l'outil (dont compression), garder le compilateur hors charge utile. Obtenir une décision documentée avant distribution commerciale; aucune dépense ou acceptation de licence payante. Identifier séparément la chaîne build (actions, Python/pip, compilateur, wheel hashes) dans le SBOM de build plutôt que de la faire passer pour des fichiers livrés. |
| CRT MSVC x64 externe | Microsoft [exige un runtime au moins aussi récent que les outils](https://learn.microsoft.com/en-us/cpp/porting/binary-compat-2015-2017) employés dans les divers composants, et documente la [distribution centrale](https://learn.microsoft.com/en-us/cpp/windows/determining-which-dlls-to-redistribute). Le registre du Windows 2022 hébergé C07 portait `14.52.37029.0`; il a passé un test **positif** pour C07. | Ce numéro n'est **pas** le minimum mesuré, ni preuve que les composants de C08 l'acceptent. Ne joindre aucune DLL CRT ou installateur Microsoft au Setup. Lien Microsoft officiel et installation séparée dans VM de test seulement. |

## Procédure CRT native (pas exécutée dans ce lot)

- Environnement distinct : PC x64 de test licencié ou VM autorisée, avec
  instantanés propres indépendants. L'image GitHub Windows préchargée aide
  pour le test positif, pas pour reproduire un Windows sans CRT. Ne pas
  masquer le registre ou désinstaller le runtime sur le PC habituel.
- **A – absent** : x64 vierge, relever architecture/version Windows,
  absence de clé HKLM64 x64 et DLL runtime non chargées; lancer Setup signé ou
  non signé selon le candidat exact, vérifier message refus, traces, aucun
  raccourci/version active/inventaire touché. Ne jamais ignorer le prérequis.
- **B – incompatible** : image vierge séparée, installer un paquet officiel
  x86 uniquement, puis autre image avec ancienne v14 x64 officielle à la
  provenance et signature vérifiées. Tester aux limites qualifiées, pas avec
  des valeurs de registre modifiées. Si pas de référence Microsoft officielle
  gratuite pour un ancien paquet admissible, ce cas reste bloqué.
- **C – référence** : instantané vierge et [lien Microsoft officiel x64](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/);
  enregistrer version de fichier numérique, SHA-256 et signature éditeur
  avant installation. Relever version exacte au registre en vue x64 et
  éléments chargés (chemin classé, version, architecture et SHA sans chemins
  privés). Exercer les dépendances et opérations natifs, pas seulement Tk :
  SQLCipher, cryptography, CFFI, Pillow, Tcl/Tk et export bilingue.
- **D – continuité** : versions minimale prouvée et actuelle, tester
  installation/mise à niveau, réparation/désinstallation, restauration et
  interruptions autorisées avec identité DPAPI et données fictives. Vérifier
  que l'état actif n'avance pas sous échec, et que la dernière version
  fonctionnelle et les données restent utilisables.
- Déterminer le plus récent toolset des binaires exacts à partir des dossiers
  de build. Les imports PE, le couple LinkerMajor/Minor, un registre présent
  et un seul succès ne suffisent pas à établir le minimum. Si une borne de
  support prudente est exigée avant ce travail, la documenter explicitement
  comme telle et ne pas la réduire sur un simple succès d'import.

## Dépose expérimentale DarkGarden exécutée

Le pruner opère exclusivement dans un assemblage non scellé, vérifie les
sept SHA-256 exacts du contenu de la roue, vérifie le RECORD unique et le
digest/taille exact, refuse liens/réanalyses et ne fait aucun retrait
générique. L'unique référence dans les modules ReportLab est son exemple
`graphics/testshapes.py` (démo DarkGarden, hors parcours produit).
Les PDF C07 utilisent uniquement Helvetica / Helvetica-Bold.

- Linux CPython 3.12.16, sources QryptPath C07 et ReportLab 4.4.9 de la roue
  exacte. Rien n'a été modifié dans l'assemblage C07 d'origine.
- Diff mesuré : 0 ajout, 7 fichiers DarkGarden retirés et seulement
  `reportlab-4.4.9.dist-info/RECORD` modifié. Les autres notices, police Vera
  et contenu ReportLab sont restés à l'identique.
- Quatre exports déterministes FR/EN (décision/annexe) ont gardé leurs SHA-256
  avant et après. Quatre tests PDF existants ont réussi avec pypdf; durée
  0,975 s après retrait. Pas de test Windows ni d'installation effectués.
- Intégration : `py -3.12 distribution/omit_darkgarden_consol08.py <payload>`
  après installation des roues et avant `--seal`; appliquer de manière
  identique aux deux constructions C08, jamais aux références historiques.
  Tout échec annule l'assemblage ; ne pas sceller une zone partielle.

## Identité native Linux observée

`distribution/observe_cipher_consol08.py` est une sonde en mémoire,
sans ouverture de la base active et sans clé réelle. Exécutée avec
l'extension Linux de l'ancienne charge jetable C05, SHA-256
`edcabd06bc384214e5b9c8e3bdb4d08c894f95065ddb8b720d40a82f27099972`.
Linux 6.18.64 x86_64/glibc 2.41, CPython 3.12.16. La sonde a observé
SQLCipher **4.20.0 community**, SQLite **3.54.1** (identifiant source
`2026-10-16 14:45:20 555e07ef33f69a0957d24d8e555b702464a131d6f1607f4c3c1e4551e8e6alt1`)
et OpenSSL **3.6.0** intégré. Le module SSL de l'interpréteur expose
séparément **3.5.9**. Les chaînes de version relevées statiquement
dans le PE Windows concordent; exécuter cette sonde dans le Desktop
Windows exact pour confirmer l'édition et la configuration Windows.
[PyPI](https://pypi.org/project/sqlcipher3/) ne présente pas de version
postérieure à 0.6.5 au moment de la lecture; un simple upgrade du wrapper
n'est donc pas une correction démontrée. Le prérequis suivant est une
roue documentée reconstruite sur un fournisseur OpenSSL maintenu et
corrigé, ou une distribution de même qualité dont l'origine est attestée.
