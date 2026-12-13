# REGRESSION-RECOVERY-01 — QryptPath

Les résultats initiaux ci-dessous ont été établis sur TLS-EVIDENCE-02.
Aucune assertion existante n’a été modifiée. Aucun paquet installé, aucun service commercial lancé, aucun push.

## Diagnostic

- Le passage historique Windows 3.14 comptait 79 réussites, 31 erreurs indiquant directement `cryptography` absent, trois `AttributeError` de résolution de patch et trois échecs d’assertion.
- Windows 3.12 : `cryptography 48.0.0` présent, `tkinter` absent. Sur les 80 cas de `test_offline_planner.py`, 46 réussissent et 34 s’arrêtent sur l’import Tk; aucun échec d’assertion. La mesure de la suite est 177,223 s, sortie 1. Elle ne peut pas qualifier l’interface.
- Sous 3.14 sans dépendance, les imports directs de `offline_inventory_supervisor` et `offline_windows_task` échouent tous deux sur l’import transitif de `cryptography`, et non sur l’absence des modules eux-mêmes. `unittest.mock.patch` signale alors indirectement un attribut introuvable.
- Un passage 3.14 avec Tk 8.6 et `cryptography 51.0.1` a fait réussir les trois cas de résolution, les trois assertions signalées et un cas d’inventaire supplémentaire : 7/7 en 7,146 s. C’est une comparaison dans le même interpréteur, sans changement des assertions ni du produit. L’inventaire, l’enregistrement chiffré et l’ouverture du projet étaient affectés par l’environnement.
- Debian WSL2 : l’accès au répertoire Windows n’est pas requis. Une archive du commit exact est transférée en local via stdin et extraite dans un répertoire jetable créé par l’utilisateur courant. Aucun sudo, changement de permissions ni montage de disque. L’essai exploratoire a validé trois cas non graphiques et signalé l’absence de Tk sur un quatrième. Aucun verdict Desktop Debian n’en découle.

## Reproduction

Windows, depuis ce checkout, avec les chemins vers **la staging R4 déjà vérifiée**, pas des téléchargements :

```powershell
py -3.14 tests/run_regression_recovery_01.py --stage <R4-stage> --manifest <INSTALLED-PAYLOAD-SHA256SUMS.txt>
```

Le runner copie uniquement les 165 fichiers de dépendances SHA-256 manifestés vers un répertoire temporaire neuf (pas de bytecode de cache), refuse les fichiers supplémentaires et les empreintes divergentes, puis configure seulement l’environnement de ses processus enfants. Prévol seul : `--preflight-only`. Utiliser une source et un manifeste de confiance; comparer des condensats ne suffit pas à prouver l’identité d’un éditeur. Le produit et le Python installé ne sont pas modifiés.

Debian depuis Windows, sans accès à `/mnt/c` :

```powershell
py -3.12 tests/run_regression_recovery_01_wsl.py
```

Le lanceur utilise le commit courant exact, pas les fichiers de travail et imprime le hash du TAR; il exécute trois contrôles du planificateur sans interface puis les 36 contrôles ciblés TLS et graphe. La suite Windows élargie et les contrôles Debian sont distincts; les essais graphiques Debian et le parcours Desktop–Keycloak–Stripe restent non qualifiés.
