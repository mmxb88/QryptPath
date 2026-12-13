# PQC-MIGRATION-01

Propose une revue priorisée et hors ligne, pas un calendrier d'exécution.
Après analyse autorisée, appeler `PlanningSession.plan_pqc_migration`
avec consentement distinct. Les dépendances de l'inventaire approuvé
restent l'unique ordre de précédence. À niveau égal, la plus proche échéance
déclarée (y compris celle d'un dépendant) passe d'abord, puis la politique
d'exposition existante. Une dépendance en attente reste visible.

```python
assumptions = {
    "tenant": "lab",
    "inventory_sha256": report["source_sha256"],
    "estimates": {"gateway": {
        "target": "candidate-hybrid-lab",
        "compatibility": "unknown",
        "deadline_utc": None,
        "effort_hours": None,
        "cost_minor": None,
        "currency": None,
    }},
}
review = session.plan_pqc_migration(
    assumptions, as_of="2026-12-13T17:00:00Z",
    tls=tls_claims, ssh=ssh_claims, pki=(snapshot, mapping),
    adcs=(publications, policies, scope), authorized=True,
)
```

Les entrées TLS/SSH sont les preuves brutes des contrats actuels, pas des
résultats de revue importés comme vrais. PKI et AD CS sont facultatifs,
avec empreintes et liaisons exactes. Les preuves natives TLS/PKI actuelles de
la session demeurent limitées à ce laboratoire. L'annexe contient des
références SHA-256 et des états, ni extrait d'origine ni clé/certificat.
Les empreintes lient les octets ou l'objet canonique, jamais l'auteur.

L'effort (`effort_hours`) et le coût (`cost_minor`, en unité monétaire
mineure déclarée) sont des estimations fournies; zéro explicite ne
signifie pas inconnu. Les dates sont des échéances UTC du demandeur, pas
une prévision quantique, et les durées en mois restent des bornes par
dépendances. Aucun coût n'est imputé ni agrégé, aucun budget ni capacité
n'est supposé. Même avec des preuves déclarées cohérentes, une ligne
peut au plus être candidate à une **évaluation de laboratoire**.
Il n'y a pas d'autorisation, de déploiement, de verdict de conformité ou
de conclusion de compatibilité en production.

Reproduction depuis le checkout: `python -m unittest discover -s tests -p test_pqc_migration_01.py`.
