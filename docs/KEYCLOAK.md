# VENOTH v0.2 — intégration Keycloak / OIDC

Guide pas à pas pour brancher le Protocole VENOTH sur un vrai
Keycloak. Objectif : l'agent IA reçoit sa propre identité non humaine
(compte de service Keycloak), des jetons courts liés à une capsule
d'intention, et la passerelle vérifie chaque action par introspection
avant d'autoriser.

> **Ne donnez plus vos identifiants aux IA.** L'agent ne se connecte
> jamais avec le compte d'un humain : il utilise le client
> `venoth-agent` en flux `client_credentials`.

## 1. Prérequis

- Docker avec Docker Compose (pour le Keycloak de démonstration).
- Python 3.10 ou plus. Aucune dépendance Python externe.

## 2. Démarrer Keycloak

```bash
cd deploy/keycloak
docker compose up
```

Keycloak démarre en mode développement sur http://localhost:8080 et
importe automatiquement le realm `venoth` depuis
`realm-venoth.json`.

Identifiants de démonstration (à changer immédiatement hors
laboratoire local, ils sont marqués `CHANGE-ME` dans les fichiers) :

| Élément | Valeur de démo |
|---|---|
| Console admin | `admin` / `CHANGE-ME-admin` |
| Client agent | `venoth-agent` / `CHANGE-ME-venoth-agent-secret` |
| Client passerelle | `venoth-gateway` / `CHANGE-ME-venoth-gateway-secret` |
| Utilisateur humain de démo | `venoth.demo` / `CHANGE-ME-demo-password` |

## 3. Vérifier le realm

1. Ouvrir http://localhost:8080 et se connecter à la console admin.
2. Choisir le realm **venoth** (menu en haut à gauche).
3. **Clients** : `venoth-agent` (compte de service activé, flux
   standard désactivé) et `venoth-gateway` (audience des jetons).
4. **Client scopes** : `venoth:act`, avec les mappers d'audience
   (`venoth-gateway`) et de claims `venoth_intent_id`,
   `venoth_action`, `venoth_resource`.
5. **Realm roles** : `venoth-agent` et `venoth-human`.
6. **Users** : l'humain de démonstration `venoth.demo`.
7. Durée de vie des access tokens : **120 secondes** (réglage du
   realm et des clients). Un jeton d'agent volé expire vite, et la
   révocation le tue immédiatement.

Vérification rapide en ligne de commande :

```bash
curl http://localhost:8080/realms/venoth/.well-known/openid-configuration
```

## 4. Lancer la démonstration

Depuis la racine du projet :

```bash
python -m venoth.demo_keycloak
```

La démonstration enchaîne :

1. découverte OIDC du realm ;
2. création d'une capsule d'intention signée (résumer les factures) ;
3. obtention d'un jeton d'agent par `client_credentials` — le sujet
   du jeton est le compte de service, pas l'humain ;
4. action conforme autorisée (introspection + claims d'intention +
   audience vérifiés) ;
5. action hors intention refusée (export de données) ;
6. révocation du jeton (RFC 7009), puis nouvelle tentative refusée :
   c'est le kill switch côté IAM.

Variables d'environnement pour pointer vers un autre Keycloak :

```bash
VENOTH_KEYCLOAK_URL=http://localhost:8080
VENOTH_KEYCLOAK_REALM=venoth
VENOTH_AGENT_CLIENT_ID=venoth-agent
VENOTH_AGENT_SECRET=<secret du client>
python -m venoth.demo_keycloak
```

Si Keycloak n'est pas démarré, la démonstration l'explique et
s'arrête proprement, sans fausse réussite.

## 5. Lancer les tests

```bash
python -m unittest discover -s tests -v
python benchmarks/attack_suite.py
```

Les tests Keycloak (`tests/test_keycloak.py`) utilisent un faux
serveur HTTP local qui simule découverte, token, introspection et
révocation : ils tournent sans Docker, y compris en CI. Le test en
conditions réelles se fait avec la démonstration ci-dessus, Docker
démarré.

## 6. Comment la liaison jeton <-> intention fonctionne

Un jeton Keycloak classique prouve *qui* est l'agent. VENOTH exige
en plus *pour quoi* il agit. Trois claims lient le jeton à
l'intention signée :

| Claim | Signification |
|---|---|
| `venoth_intent_id` | identifiant de la capsule d'intention |
| `venoth_action` | seule action autorisée par ce jeton |
| `venoth_resource` | seule ressource autorisée par ce jeton |

`KeycloakClient.authorize_with_intent()` refuse l'action si le jeton
est inactif (introspection RFC 7662), expiré, d'audience incorrecte,
ou si un seul de ces claims ne correspond pas exactement à la
capsule, à l'action et à la ressource demandées. Un jeton émis pour
résumer une facture ne peut donc pas servir à exporter des salaires,
même s'il est encore valide côté IAM.

Dans le realm de démonstration, ces claims sont portés par des
mappers d'attributs du compte de service. En entreprise, le schéma
cible est un **token exchange** (RFC 8693) : la passerelle échange le
jeton de l'agent contre un jeton restreint à l'intention approuvée,
après vérification de la capsule signée par l'humain.

## 7. Ce qui est réel, ce qui reste laboratoire

**Réel en v0.2 :**

- découverte OIDC, flux `client_credentials`, identité non humaine
  distincte (compte de service) ;
- introspection RFC 7662 et révocation RFC 7009 contre un vrai
  Keycloak ;
- audience, expiration courte (120 s) et claims d'intention
  vérifiés avant autorisation ;
- realm importable, rôles et scopes dédiés.

**Encore laboratoire :**

- la capsule d'intention est signée en HMAC-SHA256 avec un secret de
  laboratoire ; la cible est une signature passkey/WebAuthn de
  l'humain (v0.3) ;
- la signature JWT n'est pas vérifiée localement via JWKS (RS256) :
  la vérité vient de l'introspection, méthode recommandée pour des
  jetons révocables ; `fetch_jwks()` prépare la validation locale ;
- les claims d'intention passent par des mappers d'attributs en
  démonstration ; le token exchange RFC 8693 est la cible entreprise ;
- Keycloak de démonstration en mode dev, secrets `CHANGE-ME` :
  jamais en production ;
- aucun connecteur métier réel (e-mail, CRM, MCP) n'est encore
  branché derrière la passerelle.

## 8. Sécurité

- Ne jamais committer un vrai secret client : variables
  d'environnement ou gestionnaire de secrets.
- En production : Keycloak en mode production derrière HTTPS, base
  de données dédiée, rotation des secrets, durée de vie des jetons
  courte, et journalisation des introspections refusées vers le SOC.
- La révocation d'un jeton et la désactivation du compte de service
  sont les deux kill switches de l'agent : les tester avant la mise
  en service.
