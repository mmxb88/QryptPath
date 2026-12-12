# R23 Desktop abonnement — candidat natif, pas de mise en production

La section Abonnement fait partie du vrai formulaire WinForms. Elle affiche une
projection à durée limitée : identité opaque, organisation, offre, état, période,
annulation programmée et services autorisés. Déconnexion locale : jeton mémoire et
projection abandonnés, pas de révocation Keycloak. Aucun secret client permanent,
pas de jeton écrit sur disque ni de jeton de renouvellement conservé. L'inventaire,
l'historique et les exports locaux restent indépendants de la session commerciale.

Le client utilise Authorization Code et PKCE S256, navigateur système, retour
exact 127.0.0.1, state aléatoire et émetteur exact. Pas de contournement TLS,
de redirection de transport ni de proxy manuellement accepté. L'administrateur d'un
laboratoire doit fournir un émetteur HTTPS approuvé, un client OAuth Desktop public
configuré en S256, son port de retour inscrit et l'API HTTPS via les paramètres
QRYPTPATH_DESKTOP_ISSUER, QRYPTPATH_DESKTOP_CLIENT,
QRYPTPATH_DESKTOP_CALLBACK_PORT et QRYPTPATH_DESKTOP_SUBSCRIPTION.
Aucune liaison publique de ces paramètres n'a été installée.

L'API WSGI testée utilise la correspondance serveur ExternalIdentity et le droit
LocalAccess, sans prendre une organisation en paramètre, et ne retourne aucun
identifiant Stripe. Deux vérifications entourent la projection ; changement en
cours renvoie 409, jamais un droit. La projection n'est pas une permission
réutilisable. Le serveur MSP garde sa propre autorisation R22. Le raccordement de
cet endpoint derrière un véritable serveur HTTPS et d'une identité Desktop
Keycloak réelle n'est pas qualifié par ces tests.

Sept contrôles natifs WinForms sur le PC avec une forme de réponse synthétique.
Vingt-cinq tests de l'API et des frontières existantes avec SQLite réel et identité
de laboratoire synthétique. Prévol : l'hôte local a présenté un certificat
auto-signé non approuvé sous Debian ; prévol Windows sans réponse vérifiée. Aucun
contournement légitime n'a été supposé et aucun vrai navigateur n'a été ouvert
pour s'authentifier. Les résultats ne démontrent pas une connexion commerciale
Keycloak, une souscription Stripe, une révocation distante, une nouvelle collecte
Windows/Debian, une installation complète ni la correction de l'invalidation
globale d'un compte Stripe. R4 et les tâches planifiées n'ont pas été modifiés.