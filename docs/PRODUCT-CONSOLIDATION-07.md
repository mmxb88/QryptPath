# QryptPath C07 · revue interne

Base C06 c70f9efb30c8bd470a4400905a2bb817a4662543 et produits précédents
inchangés. Le workflow vérifie une seule révision pour les tests Windows,
Linux et l'assemblage. Aucun programme d'installation n'est uploadé.

- La vue de maintenance lance les copies et la rotation sur une connexion
  de travail, sans passer d'objet Tk ou la connexion active au worker.
  Consentement, arrêt coopératif et révocation de portée ; une copie peut
  exister après interruption, jamais de remplacement de la base active.
  Limite 16 Mio conservée. Récupération portable verrouillée.
- Autorité : vérificateur épinglé en lecture seule sur tête signée. Les
  tests ne constituent pas une séparation OS de production ni une
  autorisation de sélectionner une nouvelle génération.
- Auth : PKCE S256, réponse loopback bornée et jeton signé ; rôles et droits
  séparés. Le banc RSA/loopback n'authentifie pas un vrai compte Keycloak et
  ne connecte pas Stripe Test. Aucun octroi d'administration par abonnement.
- Setup : Inno 6.7.4 officiel épinglé, signature du compilateur vérifiée ;
  les binaires de test munis de barrières restent jetables. La version
  conservatrice du CRT exigée correspond à une version observée, non au
  véritable minimum des binaires compilés ou de leurs roues. Aucune
  modification du PC hôte pour retirer un runtime.
- Les cinq écarts d'assemblage de C06 font l'objet d'une nouvelle
  vérification de manifestes complets. La comparaison de l'EXE non signé
  est séparée. Le fichier SBOM est le seul artefact CI autorisé.

## Chaîne de distribution et accès

[Microsoft : compatibilité et redistribuable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist/).
Le runtime installé doit être au moins de la version des outils de
compilation utilisés par chaque dépendance ; le minimum numérique global
ne se déduit ni du fichier PE, ni de la seule réussite sur un hôte.

[Inno : licence](https://raw.githubusercontent.com/jrsoftware/issrc/is-6_7_4/license.txt)
et [flag de conservation des dates](https://jrsoftware.org/inno-setup/documentation/topic_filessection.htm).
Le compilateur est un outil de build, distinct de la charge utile ; les
avis applicables à la sortie Inno et aux composants statiquement incorporés
restent à clore. Vérifier Tcl/Tk, CPython, CRT externe, OpenSSL et dépendances
des roues à partir de leurs notices et provenance, pas d'une déduction du
nom de la licence. Distinguer SHA-256 et identité Authenticode.

Préparer un dossier de signature à partir de l'EXE final non signé :
SHA-256, correspondance SBOM, certificat éditeur autorisé, politique
d'horodatage, vérification de la chaîne et requalification du candidat signé.
Aucun achat, contact d'autorité ou signature dans cette revue.

Narrateur et zoom système 100/150/200 % nécessitent une session interactive
autorisée distincte. Un test Tk piloté ne vaut pas étude utilisateur ou
qualification d'accessibilité.
