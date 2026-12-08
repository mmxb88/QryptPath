# Guided evaluation — reproducible delivery playbook (draft)

This is a proposed delivery procedure for the paid service, not an available service or commitment. The free exercise can be followed independently. Use fictional data only.

## 75-minute session / Séance de 75 minutes

| Minutes | Activity | Outcome |
| --- | --- | --- |
| 0–10 | Scope, goals, limits | Agree one decision to explore; no real infrastructure or private data |
| 10–25 | Inventory and roles | Identify the CA, gateway, VPN, storage and laboratory KEM; distinguish reported evidence from verification |
| 25–40 | Baseline assessment | Explain the dependency chain and conditional confidentiality interval |
| 40–55 | Alternative scenario | Change only the CA migration duration from 8 to 2 months; compare outputs |
| 55–65 | Interpret the trade-offs | Discuss feasibility assumptions, missing evidence, and why this is not a resource-loaded schedule |
| 65–75 | Recap | Record reproducible inputs, outputs, limits and questions for the team's own investigation |

## Reproduction

Use the exact historical public core described in [QUICKSTART-CLI.md](QUICKSTART-CLI.md). Inspect the source before executing. In a fresh checkout of that pinned revision:

```sh
python -B -m qryptpath examples/synthetic.json --horizon 60 180 > baseline.json
python -c "import json,pathlib; p=pathlib.Path('examples/synthetic.json'); d=json.loads(p.read_text()); a=[x for x in d['assets'] if x['id']=='ca']; assert len(a)==1 and a[0]['duration_months']==8; a[0]['duration_months']=2; f=open('alternative.json','x',encoding='utf-8'); json.dump(d,f); f.close()"
python -B -m qryptpath alternative.json --horizon 60 180 > alternative-result.json
```

Use a new working directory; do not overwrite existing results. The alternative is a hypothetical duration change, not a claim that any actual CA migration can be accelerated.

## Expected comparison (arithmetic from the documented model; pending execution)

| Metric | Baseline | Alternative |
| --- | ---: | ---: |
| CA earliest finish, months | 8 | 2 |
| Gateway earliest finish, months | 12 | 6 |
| VPN earliest finish, months | 18 | 12 |
| Gateway margin at Q=60, months | +72 | +66 |
| Gateway margin at Q=180, months | −48 | −54 |
| Quantum-vulnerable classifications | 2 | 2 |

This example shows that reducing declared migration duration changes the timing model, not the cryptographic classifications. Neither scenario establishes actual implementation security, quantum arrival, or feasibility.

## Report delivery checklist / Contenu du rapport

- Session date, language, fictional exercise scope.
- Exact core revision and Python version.
- Input and output SHA-256 for each scenario; retain only fictional files.
- Comparison table and interpretation, verified against actual CLI output.
- Questions: confirm the VPN's actual algorithm separately; investigate CA/gateway dependency; substantiate confidentiality lifetime and feasibility of migration-duration assumptions.
- Explicit boundaries: no customer audit, production system access, compliance opinion, remediation or guarantee.
- No names, contact details or actual customer inventories in public GitHub issues or repository artifacts.

## Français — synthèse à remettre

L'exercice compare deux inventaires fictifs identiques, à l'exception de la durée déclarée de migration de l'autorité de certification. Le modèle estime une réduction de six mois du chemin de dépendances et des marges temporelles de la passerelle. Les classifications cryptographiques restent identiques. Les chiffres sont conditionnels et ne démontrent pas une réduction réelle du risque opérationnel. L'équipe doit vérifier les hypothèses et les technologies dans son propre cadre autorisé.

Commercial activation is still subject to the [owner approval gates](PROFESSIONAL-EVALUATION-OFFER-DRAFT.md). Do not present this playbook as a paid service already available.
