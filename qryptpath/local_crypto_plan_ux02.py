"""Deterministic priorities for this read-only metadata scope; never executes changes."""
from collections.abc import Mapping

SCHEMA = "qryptpath-local-crypto-inventory-ux02"
_CLASSICAL = frozenset({"RSA", "RSA-PSS", "EC", "Ed25519", "Ed448"})
_TEXT = {
 "fr": {
  "coverage": ("Compléter le relevé", "Une source ou un algorithme reste inconnu.",
               "On ne peut pas conclure à partir d’un relevé incomplet.",
               "Demander un contrôle séparé dans le périmètre autorisé.",
               "Retrouver une observation sourcée ou conserver l’état inconnu."),
  "usage": ("Confirmer l’usage réel", "Les données décrivent ce qui est visible sur ce poste.",
            "Un certificat ou une bibliothèque présent n’est pas nécessairement utilisé.",
            "Identifier le service et son propriétaire avant d’envisager un changement.",
            "Relier une observation de service obtenue avec accord à ce relevé."),
  "binding": ("Relier applications et dépendances",
              "Les inscriptions et les modules du processus ne décrivent pas toutes les dépendances.",
              "Un fichier installé ou chargé ne prouve pas un échange ni un usage en production.",
              "Après confirmation de l’usage, choisir les services autorisés dont la dépendance reste inconnue.",
              "Faire confirmer le lien entre chaque service, sa bibliothèque et une observation native datée."),
  "migration": ("Préparer la transition", "Des clés classiques sont déclarées par des certificats.",
                "Un inventaire ne dit ni où ces clés sont utilisées ni quelles chaînes en dépendent.",
                "Après confirmation, classer les services par criticité et vérifier leurs dépendances.",
                "Tester une chaîne et un service compatibles dans un environnement autorisé."),
 },
 "en": {
  "coverage": ("Close evidence gaps", "A source or algorithm is unknown.",
               "An incomplete inventory cannot support a definite conclusion.",
               "Request a separate check within the authorized scope.",
               "Find source-backed evidence or keep this item unknown."),
  "usage": ("Confirm actual use", "The data describes what is visible on this workstation.",
            "A certificate or library being present does not prove that it is used.",
            "Identify the service and its owner before considering any change.",
            "Match a separately authorized service observation to this inventory."),
  "binding": ("Link applications to dependencies",
              "Installer records and process modules do not identify all dependencies.",
              "A file being installed or loaded does not prove a real exchange or production use.",
              "After confirming use, select authorized services whose dependencies remain unknown.",
              "Confirm each link between service, library, and dated native observation."),
  "migration": ("Prepare migration", "Some certificates declare classical keys.",
                "Inventory alone cannot identify the services or trust paths using those keys.",
                "After confirming use, sort services by criticality and check their dependencies.",
                "Test a compatible trust chain and service in an authorized environment."),
 },
}

def proposals(inventory: Mapping, language: str = "fr") -> tuple[dict, ...]:
    if inventory.get("schema") != SCHEMA or language not in _TEXT:
        raise ValueError("unsupported plan input")
    summary = inventory["summary"]
    steps = []
    if any(summary.get(k, 0) for k in ("unknown", "missing", "unsupported", "refused")):
        steps.append(("coverage", 1, ()))
    rows = inventory["observations"]
    has_scope = any(r.get("kind") in ("application", "loaded_library", "configuration")
                    for r in rows)
    if summary.get("observed", 0):
        answer = ("coverage",) if steps else ()
        steps.append(("usage", 2, answer))
        if has_scope:
            steps.append(("binding", 3, ("usage",)))
        if any(r.get("kind") == "certificate" and
               r.get("label", "").partition(" / ")[0] in _CLASSICAL
               for r in rows):
            steps.append(("migration", 4 if has_scope else 3,
                          ("binding",) if has_scope else ("usage",)))
    fields = ("title", "problem", "importance", "action", "verification")
    return tuple({"id": ident, "priority": p, "depends_on": depends,
                  **dict(zip(fields, _TEXT[language][ident]))}
                 for ident,p,depends in steps)
