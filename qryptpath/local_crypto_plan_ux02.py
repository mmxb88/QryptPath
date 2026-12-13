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
    if summary.get("observed", 0):
        answer = ("coverage",) if steps else ()
        steps.append(("usage", 2, answer))
        if any(r.get("kind") == "certificate" and
               r.get("label", "").partition(" / ")[0] in _CLASSICAL
               for r in inventory["observations"]):
            steps.append(("migration", 3, ("usage",)))
    fields = ("title", "problem", "importance", "action", "verification")
    return tuple({"id": ident, "priority": p, "depends_on": depends,
                  **dict(zip(fields, _TEXT[language][ident]))}
                 for ident,p,depends in steps)
