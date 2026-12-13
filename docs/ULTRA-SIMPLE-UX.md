# QryptPath — ULTRA SIMPLE UX (P0)

Statut : critères d'acceptation et protocole d'évaluation. Aucun objectif utilisateur n'est déclaré atteint sans observations de participants consentants.

## Le parcours / The default path

1. **Analyser / Analyze** : afficher l'organisation, la source et ce que QryptPath lira avant de démarrer. Le choix ne confère ni nouveau droit ni élévation. Détecter uniquement les composants accessibles dans le périmètre autorisé. Un simple examen d'un index existant doit être nommé comme tel, pas comme une nouvelle collecte. Ne jamais déclencher de contrôle réseau ou de modification depuis ce bouton.
2. **Comprendre / Understand** : afficher d'abord les priorités et la couverture. Chaque recommandation répond à quatre questions : quel est le problème, pourquoi c'est important, que faire, comment vérifier. Les observations datées et sourcées, les inconnues et les estimations ne sont pas interchangeables. Absence de preuve ne veut pas dire absence de risque.
3. **Planifier / Plan** : proposer des actions, leur ordre et les preuves attendues. Un plan est une proposition ; ni l'ouvrir ni l'exporter ne signifie qu'une modification d'infrastructure a eu lieu. Ouvrir le rapport en une interaction après les résultats.

Le **mode essentiel** est le point de départ : résultats, priorités, explications et rapport. Le **mode expert** révèle les preuves, dépendances et commandes avancées effectivement disponibles. Changer de mode n'accorde pas de droit additionnel. Une génération révoquée ferme l'index et efface l'écran, en incluant rapports et fenêtres auxiliaires. Une erreur guide vers un nouveau choix autorisé, sans révéler nom de machine, jeton, secret ou chemin interne.

Interface FR/EN, clavier sans impasse, focus visible, texte lisible sans dépendre de la couleur, progression affichée, widgets utilisables à 1024×768 et zoom Windows 125/150 %. Vérifier les lecteurs d'écran et les résolutions sur les plateformes réelles : un test Tk automatisé n'est pas une preuve de conformité globale.

## Mesure avec opérateurs consentants / Consenting-operator protocol

- Recruter uniquement après accord, idéalement 6 à 8 personnes au départ : débutants et opérateurs TI/MSP, utilisateurs clavier inclus quand possible. Le nombre est un objectif de recrutement, pas une mesure ni un seuil de preuve.
- Utiliser un environnement distinct et un inventaire fictif ou explicitement autorisé. Consentement séparé à l'observation ; aucune capture par défaut, aucun identifiant client, et droit de retrait. Conserver seulement les mesures pseudonymisées nécessaires.
- Sur la même version Windows et les deux langues, chronométrer : a) première analyse après autorisations, b) identification d'un risque confirmé et d'une donnée inconnue, c) sélection d'une prochaine action et de sa vérification, d) ouverture du rapport. Introduire un refus de périmètre prévisible et mesurer si la personne comprend la marche à suivre.
- Mesurer interactions souris/clavier, temps, erreurs, retours, interventions du facilitateur et réponses de compréhension. Ne pas expliquer la cryptographie ni corriger un participant pendant le scénario. Compter toutes les tentatives, les abandons et les erreurs, même après succès.
- Sur une seconde tâche, comparer avec et sans QryptPath sur dossiers équivalents. Alterner l'ordre entre participants. Rapporter le nombre total, médiane, dispersion, taux de réussite et motifs d'erreur, sans extrapoler à d'autres profils ou infrastructures.
- Critères cibles : première analyse en trois interactions maximum après autorisations ; prise en main sous cinq minutes ; rapport en une interaction ; aucun terminal pour l'usage courant ; critère de compréhension : distinguer un fait et une inconnue, puis expliquer le prochain geste et sa vérification. La qualification automatisée peut mesurer les commandes, jamais la prise en main humaine.
- À 1 000 et 100 000 preuves fictives, mesurer le temps de réponse de l'interface (p50/p95, plafond de résultats, recherche clavier et annulation). Reporter le moteur, version, matériel, langue et échecs. Ce test est distinct de la vitesse du moteur seul.

## Publication et frontières

Sources sur branche de revue ; ne pas fusionner dans main, publier de nouveau binaire ni changer Product Hunt, RC02, af3ca15 ou le relais. Mettre à jour FR/EN après une preuve vérifiée, avec le mot « laboratoire » ou « candidat » tant que le pilote public ne contient pas cette version.

### Données de mesure

Utiliser le [gabarit de relevé vide](../tests/ux/operator-observation-template.csv) en privé. Ne pas publier les lignes d'évaluation. Saisir un code de participant sans nom, ni adresse, ni enregistrement. Utiliser les codes A (première analyse), C (compréhension), P (plan), R (rapport) et F (refus). Pour une comparaison à périmètre identique, préparer deux variantes et une grille de correction indépendante : actifs exacts, échange et authentification distingués, dépendances respectées, prochaine vérification justifiée et inconnues visibles. Mesurer sans guidance, puis documenter les difficultés avec consentement.
