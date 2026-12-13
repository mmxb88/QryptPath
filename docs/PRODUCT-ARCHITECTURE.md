# Architecture / Architecture

```mermaid
flowchart LR
  A["Inventaire autorisé / Approved inventory"] --> S["Périmètre et provenance / Scope and provenance"]
  E["Preuves locales TLS · SSH · PKI · AD CS"] --> S
  S --> G["Graphe des dépendances / Dependency graph"]
  G --> P["Comparer échéances, hypothèses, risques / Compare scenarios"]
  P --> R["Rapport FR/EN / FR/EN report"]
  G --> C["Annexe CycloneDX 1.6 / CBOM annex"]
  R --> X["Export local explicite / Explicit local export"]
  C --> X
```

**Évaluation hors ligne / Offline assessment.** Le graphe relie un inventaire approuvé à des observations délimitées. Une donnée manquante reste inconnue. Les résultats ne modifient pas les machines. Les annexes et rapports peuvent contenir des données en clair; l’opérateur choisit une destination autorisée.

**Separate commercial boundary.** This workflow is not the WinForms subscription client or a hosted service. Native laboratory evidence describes one configuration, not production readiness.
