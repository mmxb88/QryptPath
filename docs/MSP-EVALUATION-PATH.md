# Evaluate QryptPath / Évaluer QryptPath

A short, reproducible evaluation for MSPs, PKI teams and infrastructure architects. Start with the available public assessment engine. No experimental installer, account, paid plan or client data is required.

## English

### One assessment, three decisions

Use the [fictional inventory](../examples/synthetic.json) to evaluate a certificate authority, gateway, legacy VPN, symmetric storage and a reported post-quantum component.

1. Follow the [public CLI quickstart](QUICKSTART-CLI.md). Git and Python 3.10+ are required; no third-party Python packages are needed.
2. Compare the output with the [worked assessment](FIRST-MIGRATION-ASSESSMENT.md): the dependency-only chain reaches 18 months, and the gateway's confidentiality timing margins span −48 to +72 months under the stated hypothetical horizons.
3. Decide which question would help your team: missing algorithm evidence, migration dependencies or long-lived confidentiality. Try changing one fictional assumption and compare the resulting assessment.

The timing margins are conditional scenario outputs, not quantum-computer forecasts. Dependency-only completion is not a staffed deployment schedule. This portable engine does not scan your network or modify systems.

### What would make this useful to your team?

[Share an evaluation outcome or interest in guided evaluation](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml).

Tell us which decision you want to improve, which workflow is missing, and whether guided evaluation, training or MSP integration would be useful. GitHub issues are public: use fictional information, never credentials, real inventories, customer details or personal contact details.

This is a non-binding evaluation and demand-discovery path, not an order or a paid support contract. Professional services are not currently offered. The MIT source license remains unchanged.

## Français

### Une évaluation, trois décisions

Utilisez l'[inventaire fictif](../examples/synthetic.json) comprenant une autorité de certification, une passerelle, un VPN historique, du stockage symétrique et un composant post-quantique déclaré.

1. Suivez le [démarrage du moteur public](QUICKSTART-CLI.md). Git et Python 3.10+ sont nécessaires, sans dépendance Python tierce.
2. Comparez le résultat avec l'[évaluation commentée](FIRST-MIGRATION-ASSESSMENT.md) : la chaîne de dépendances atteint 18 mois et la marge de confidentialité de la passerelle varie de −48 à +72 mois selon les horizons hypothétiques indiqués.
3. Identifiez la décision qui aiderait votre équipe : information cryptographique manquante, dépendances de migration ou confidentialité de longue durée. Modifiez une hypothèse fictive et comparez les résultats.

Les marges sont des résultats conditionnels, pas des prévisions de l'arrivée d'un ordinateur quantique. Le chemin de dépendances ne représente pas un calendrier avec ressources. Ce moteur portable ne scanne pas votre réseau et ne modifie aucun système.

### Quel accompagnement serait utile ?

[Partager un résultat d'évaluation ou un intérêt pour un accompagnement](https://github.com/mmxb88/QryptPath/issues/new?template=msp-evaluation.yml).

Indiquez la décision à améliorer, le besoin manquant et votre intérêt éventuel pour une évaluation guidée, une formation ou une intégration MSP. Les tickets GitHub sont publics : aucune donnée client, aucun secret, inventaire réel ni coordonnée personnelle.

Cette démarche est une évaluation et une expression d'intérêt sans engagement, pas une commande ni un contrat de support payant. Aucun service professionnel payant n'est actuellement proposé. Les droits MIT restent inchangés.

## Distribution scope / Périmètre de distribution

The [published Windows pilot](WINDOWS-PILOT-EVALUATION.md) remains a separate unsigned evaluation package. Newer laboratory builds and installers are not offered for public download here. Use fictional data only; no production security or compliance certification is implied.

Le [pilote Windows publié](WINDOWS-PILOT-EVALUATION.md) constitue une distribution d'évaluation non signée distincte. Les nouveaux installateurs de laboratoire ne sont pas proposés au téléchargement public. Données fictives uniquement; aucune certification de sécurité ou de conformité.
