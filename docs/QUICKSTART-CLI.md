# Run the public assessment engine / Exécuter le moteur d'évaluation public

No Windows executable is needed to evaluate the historical portable planning core. This procedure uses Python 3.10+ and Git, already installed, without third-party Python dependencies. It is separate from the public Windows pilot and the retained private R2 desktop candidate.

## Run locally / Exécution locale

Choose a new directory, inspect the source, and run:

```sh
git clone https://github.com/mmxb88/QryptPath.git
cd QryptPath
git checkout --detach 4cc83b33bdbb116d034334f599784ac4fb9b5357
python -B -m qryptpath examples/synthetic.json --horizon 60 180
```

On systems where Python 3 is named `python3`, use that command instead; on Windows use `py -3`. The command reads a fictional JSON inventory and writes an assessment to stdout. No network access, key generation, migration of live systems, or encrypted workspace is provided by this entry point.

The two horizons are hypothetical bounds in months. Review the reference [fictional assessment](FIRST-MIGRATION-ASSESSMENT.md) and [expected JSON](../examples/synthetic-result.json). The output is not a compliance decision, probability, or deployment schedule.

## Français

Ce parcours permet de tester le moteur historique public sans installer le pilote graphique Windows. Il utilise Git et Python 3.10 ou plus, sans dépendance Python tierce. Les deux horizons sont des hypothèses exprimées en mois. Le moteur lit l'inventaire fictif et affiche le résultat JSON. Il ne modifie aucun système et ne fournit ni coffre chiffré ni collecte réseau dans ce mode.

## Reproduced reference result / Résultat reproduit

On 2026-12-07, the three exact source files and fictional input were retrieved via the GitHub connector and reconstructed locally. Each Git blob digest was verified before executing CPython 3.13.5 in Linux without network access. The CLI exited successfully. Its 1,696-byte stdout matched the checked-in reference result byte for byte.

| File | Git blob |
| --- | --- |
| qryptpath/core.py | c79b3876562b5eba1152ebb6a3c7fa6832b4a52b |
| qryptpath/__main__.py | 23e096eac79b7719ed2ff5f31558c7f4340ea1a3 |
| qryptpath/__init__.py | 2fa64171a4a0c03abb365233a1ef40e8c27ef5d4 |
| examples/synthetic.json | 11b7576e14ffbfab65758d9ff72fcdc6fa9014bf |
| Output / reference result | 19dcbfe3b93649c02c8ec730fc92f15fcdf6a2b4 |

Output SHA-256: `2009925b3eec5b3321ee5c19b4206558ed366783e3ebc70798b45084c9db7ee9`. The gateway timing interval is −48 to +72 months; the VPN dependency chain reaches 18 months. This is a single execution of the public source example, not a new Windows binary qualification or independent audit. No GitHub Action used.

[Share evaluation feedback / Partager un retour](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml). Use fictional data only; public issues must not contain secrets or real infrastructure details.
