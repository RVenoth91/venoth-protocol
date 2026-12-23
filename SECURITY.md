# Modèle de sécurité VENOTH v0.1

## Actifs protégés

- Données métier accessibles par l'agent (documents, e-mails, dossiers, exports).
- Identités et privilèges : l'agent ne doit jamais hériter des droits complets d'un humain.
- Intention humaine : l'objectif signé ne doit pas être détourné par un contenu lu.
- Preuve : l'entreprise doit pouvoir reconstruire qui a voulu quoi, avec quelles données, et ce qui a été autorisé ou bloqué.

## Adversaires considérés

- Document, e-mail, page web ou ticket contenant une instruction cachée (injection de prompt indirecte).
- Agent manipulé ou trop privilégié tentant une action hors tâche.
- Approbation humaine réutilisée après modification des paramètres.
- Jeton volé réutilisé pour une autre action, une autre ressource ou après expiration.
- Altération des journaux après incident.
- Mémoire d'agent contaminée par une source piégée puis réutilisée plus tard.

## Garanties recherchées

1. Aucune action sensible sans capsule d'intention valide et non expirée.
2. Aucune action hors des actions, ressources, sensibilité et destinataires signés.
3. Aucune action sensible motivée uniquement par une donnée non fiable.
4. Approbation humaine valable uniquement pour les paramètres exacts présentés.
5. Jetons courts, limités à une action et une ressource, révocables individuellement ou par agent.
6. Décisions autorisées, escaladées et bloquées toutes journalisées dans une chaîne de reçus vérifiable.
7. Source piégée et données dérivées identifiables et mises en quarantaine.

## Hors périmètre v0.1

- Compromission de la passerelle VENOTH elle-même ou de son secret de signature.
- Utilisateur humain malveillant signant volontairement une intention dangereuse.
- Fuite par canal auxiliaire dans le texte généré par le modèle hors appels d'outils.
- Sécurité des connecteurs réels, non encore implémentés.
- Conformité réglementaire : VENOTH peut aider l'audit, il ne certifie pas la conformité.

## Passage en production

- Remplacer HMAC par des signatures asymétriques et WebAuthn pour l'intention.
- Déléguer l'émission des jetons à Keycloak/OIDC avec token exchange et audiences strictes.
- Stocker les reçus dans un journal append-only externe, exporté vers le SIEM.
- Ajouter limitation de débit, budgets d'actions, egress allowlist et sandbox d'exécution.
- Faire auditer le code et le modèle de menace avant tout usage sur données réelles.
