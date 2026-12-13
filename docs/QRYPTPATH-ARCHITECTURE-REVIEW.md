# Architecture de revue / Review architecture

```mermaid
flowchart LR
    A["Inventaire autorisé / Approved inventory"] --> S["Périmètre et empreintes / Scope and digests"]
    B["Preuves TLS · SSH · PKI · AD CS / Evidence"] --> S
    S --> G["Graphe de dépendances / Dependency graph"]
    G --> P["Planification et inconnues / Planning and unknowns"]
    P --> R["Rapport FR · EN / Report"]
    G --> C["Annexe CBOM 1.6 / Annex"]
    R --> E["Export explicite / Explicit export"]
    C --> E
```

**FR.** Évaluation hors ligne, pas un service hébergé. Les échéances et coûts saisis restent des hypothèses. Les annexes n’autorisent aucun changement. L’export est local, potentiellement en clair.

**EN.** Offline assessment, not a hosted service. Supplied deadlines and costs remain assumptions. Annexes do not authorize changes. Exports are local and may contain plaintext.

Le parcours commercial WinForms–Keycloak–Stripe Test reste un axe de qualification séparé.
