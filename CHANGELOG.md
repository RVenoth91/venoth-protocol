# Changelog

## v0.2.0 — 24 décembre 2026

Intégration Keycloak/OIDC réelle : l'agent reçoit sa propre identité
non humaine dans l'IAM de l'entreprise.

### Ajouté

- `venoth/keycloak.py` : client OIDC Keycloak en bibliothèque
  standard uniquement — découverte `.well-known/openid-configuration`,
  jeton d'agent par `client_credentials`, introspection RFC 7662,
  révocation RFC 7009, récupération JWKS, erreurs typées.
- Liaison jeton <-> capsule d'intention : claims `venoth_intent_id`,
  `venoth_action`, `venoth_resource` vérifiés avec audience et
  expiration avant autorisation ; un jeton émis pour une action ne
  peut pas servir à une autre.
- `deploy/keycloak/` : Keycloak de démonstration en Docker Compose
  (mode dev) et realm `venoth` importable — clients `venoth-agent`
  et `venoth-gateway`, rôles `venoth-agent` / `venoth-human`, scope
  `venoth:act`, access tokens de 120 secondes, utilisateur humain de
  démonstration. Secrets de démo marqués `CHANGE-ME`.
- `venoth/demo_keycloak.py` : démonstration CLI contre un vrai
  Keycloak local, avec explication si Keycloak n'est pas démarré.
- `docs/KEYCLOAK.md` : guide pas à pas en français.
- `tests/test_keycloak.py` : tests d'intégration avec faux serveur
  Keycloak local (découverte, token, introspection, révocation,
  flux complet, hors-intention, expiré, révoqué).

### Limites connues

- Capsule d'intention toujours signée en HMAC de laboratoire ;
  WebAuthn/passkey en v0.3.
- Signature JWT vérifiée par introspection, pas encore localement
  via JWKS (RS256).
- Claims d'intention par mappers d'attributs en démonstration ;
  token exchange RFC 8693 en cible entreprise.

## v0.1.0 — 23 décembre 2026

Première version de laboratoire du Protocole VENOTH.

### Ajouté

- Capsule d'intention humaine signée.
- Politique d'autorisation externe au modèle.
- Provenance et contamination des données, avec quarantaine des dérivés.
- Score de rayon d'impact avant action sensible.
- Approbation humaine liée aux paramètres exacts.
- Jetons de capacité éphémères, limités à une action et une ressource, révocables.
- Reçus d'action signés et chaînés par hachage.
- Règles de détection d'injection de prompt et d'exfiltration.
- Kill switch agent.
- Démonstration « la facture piégée », 24 tests et benchmark d'attaques.
- Documentation d'architecture et modèle de sécurité.

### Limites connues

- Signatures HMAC de laboratoire ; WebAuthn et clés asymétriques à venir.
- Aucun connecteur réel ; intégration Keycloak/OIDC à venir.
- Données de démonstration entièrement fictives.
