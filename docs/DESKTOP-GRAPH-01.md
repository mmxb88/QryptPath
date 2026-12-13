# Desktop dependency graph (declared inventory only)

From a valid authorized local inventory or encrypted project, choose an asset and open **Graphe**.
The middle lane searches IDs and algorithms, the left lane shows direct dependencies,
and the right lane shows direct dependents. Select a center asset or follow a relationship
with double click or Enter. This is a bounded one-hop navigation view, not a force-directed
layout; paths are explored step by step. Revoking consent, changing analysis inputs,
locking or replacing the report closes the view.

The graph consumes the validated dashboard snapshot and does not add relationships, touch
the network, collect evidence, or export files. It does not treat SSH/TLS/PKI/AD CS
observations from companion tools as automatically verified dependencies. No real asset,
organization, native cryptography qualification, or production access is implied.
