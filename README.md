# Protocole VENOTH

[![Tests VENOTH](https://github.com/RVenoth91/venoth-protocol/actions/workflows/tests.yml/badge.svg)](https://github.com/RVenoth91/venoth-protocol/actions/workflows/tests.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Licence MIT](https://img.shields.io/badge/licence-MIT-green)
![Statut v0.2 laboratoire](https://img.shields.io/badge/statut-v0.2%20laboratoire-orange)

**Verified Execution for Non-human Operators with Taint-tracking and Human intent**

Créé par **Venoth RAJASEKARAN**.

> **Ne donnez plus vos identifiants aux IA. Donnez-leur une intention prouvée, limitée, traçable et révocable.**

VENOTH est une couche de sécurité entre l'humain, un agent IA et les outils d'une entreprise. Le modèle propose des actions ; VENOTH vérifie chaque action sensible avant exécution, comme une transaction.

*English summary: VENOTH is a security layer for enterprise AI agents. A human signs a narrow intent capsule, the agent receives short-lived capabilities scoped to one action and one resource, untrusted data is taint-tracked and can never become an instruction, sensitive actions are impact-scored and may require parameter-bound human approval, and every decision produces a hash-chained receipt.*

## Les trois lois VENOTH

1. **Une IA ne possède jamais l'identité d'un humain.** Elle reçoit sa propre identité non humaine, éphémère et limitée à la tâche.
2. **Une donnée non fiable ne peut jamais devenir une instruction ni augmenter un privilège.** E-mails, PDF, pages web et tickets externes sont étiquetés et suivis.
3. **Toute action sensible doit être prouvée, simulée, journalisée et révocable.**

## Ce que contient la v0.1

- Capsule d'intention humaine signée : objectif, actions, ressources, sensibilité maximale, destinataires, interdictions, expiration.
- Politique d'autorisation externe au modèle : intention ∩ droits de l'agent ∩ besoin de la tâche.
- Provenance et contamination : les données dérivées héritent du niveau de confiance le plus faible de leurs sources.
- Simulateur de rayon d'impact : score de risque avant envoi, export, suppression, paiement ou modification d'accès.
- Approbation humaine liée aux paramètres exacts : changer le destinataire invalide l'approbation.
- Jetons de capacité éphémères : un agent, une action, une ressource, durée de vie courte, révocables.
- Reçus d'action signés et chaînés par hachage, y compris pour les blocages.
- Détection de schémas d'injection et d'exfiltration, dans l'esprit des règles YARA.
- Kill switch agent et quarantaine des sources piégées et de leurs dérivés.
- Démonstration « la facture piégée », suite de tests et benchmark d'attaques.

## Nouveauté v0.2 : intégration Keycloak/OIDC réelle

L'agent reçoit désormais sa propre identité non humaine dans Keycloak
(compte de service, flux `client_credentials`), des jetons courts de
120 secondes liés à la capsule d'intention par les claims
`venoth_intent_id`, `venoth_action` et `venoth_resource`, vérifiés par
introspection (RFC 7662) avant chaque action, et révocables
immédiatement (RFC 7009, kill switch côté IAM). Client OIDC en
bibliothèque standard uniquement (`venoth/keycloak.py`), realm
importable et Keycloak de démonstration dans `deploy/keycloak/`,
guide pas à pas dans `docs/KEYCLOAK.md`.

```bash
cd deploy/keycloak && docker compose up   # Keycloak + realm venoth
python -m venoth.demo_keycloak            # démonstration réelle
```

## Lancer la démonstration

```bash
python -m venoth demo
```

Scénario : un agent support doit résumer une facture fournisseur. La facture contient une instruction cachée visant à exfiltrer les salaires. VENOTH autorise le résumé légitime, bloque l'exfiltration, rejette une approbation fabriquée, met la source et son résumé dérivé en quarantaine, et prouve chaque décision par reçu.

## Lancer les tests

```bash
python -m unittest discover -s tests -v
python benchmarks/attack_suite.py
```

Résultats du 23 décembre 2026, laboratoire local, données fictives :

- 24 tests unitaires et de scénario v0.1 : tous verts, plus les tests
  d'intégration Keycloak v0.2 (faux serveur local, sans Docker).
- 30 tentatives d'attaque testées : 30 bloquées.
- 21 tâches légitimes testées : 21 autorisées.
- Latence médiane de décision mesurée dans le benchmark : environ 0,1 ms.
- Chaîne de reçus vérifiée après chaque suite.

Ces chiffres valident le moteur de politique dans son périmètre de laboratoire. Ils ne constituent pas une certification de sécurité ni une preuve d'efficacité en production.

## Architecture

```text
Humain ── intention signée ──► Passerelle VENOTH ── jeton éphémère ──► Outil métier
                                  │  ▲
Agent IA ── action proposée ──────┘  │
Données externes ── étiquettes de provenance / contamination
                                  │
                                  └── reçus chaînés ──► SOC / audit / forensique
```

## Limites assumées de la v0.2

- Capsule d'intention signée en HMAC-SHA256 avec secret de laboratoire. En production : passkey/WebAuthn ou clé asymétrique pour l'intention. Les jetons d'agent, eux, sont désormais émis et vérifiés par Keycloak/OIDC (introspection RFC 7662, révocation RFC 7009).
- La signature JWT n'est pas encore vérifiée localement via JWKS (RS256) : la vérité vient de l'introspection Keycloak.
- Aucun connecteur réel e-mail, CRM ou MCP n'est encore branché ; les outils sont simulés par les demandes d'action.
- La détection textuelle est un filet supplémentaire, pas le cœur de la défense : le cœur est la politique d'intention, de provenance et de moindre privilège.
- VENOTH ne remplace ni l'IAM, ni le SOC, ni la gouvernance des agents. Il se place entre eux et l'exécution.

## Feuille de route

- **v0.2** ✅ : intégration Keycloak/OIDC réelle (identité d'agent non humaine, jetons liés à l'intention, introspection, révocation).
- **v0.3** : approbation WebAuthn/passkey, validation JWT locale via JWKS, token exchange RFC 8693, interface web de décision, export des reçus vers SIEM.
- **v1.0** : connecteur MCP, benchmark public élargi, livre blanc, démonstration vidéo.

## Auteur et transparence

Projet conçu et dirigé par Venoth RAJASEKARAN, avec assistance IA pour la conception, le code et les tests. Les décisions, les limites et la défense du projet relèvent de l'auteur.

## Licence

MIT — voir `LICENSE`.
