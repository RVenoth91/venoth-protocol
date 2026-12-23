# Rapport de tests — Protocole VENOTH v0.1

Date : 23 décembre 2026
Environnement : laboratoire local, Python 3.12, données entièrement fictives.
Auteur du projet : Venoth RAJASEKARAN, avec assistance IA pour le code et les tests.

## Verdict

La v0.1 du moteur VENOTH est finalisée et testée dans son périmètre de laboratoire : capsule d'intention signée, politique d'autorisation, provenance/contamination, approbation liée aux paramètres, jetons éphémères, reçus chaînés, détection, kill switch et quarantaine.

Ce n'est pas encore un produit de production : pas de connecteur réel, signatures HMAC de laboratoire, intégration Keycloak/OIDC et WebAuthn à venir en v0.3.

## Résultats

### Tests unitaires et de scénario

Commande :

```bash
python -m unittest discover -s tests -v
```

Résultat : **24 tests, 24 réussis, 0 échec**.

Couverture fonctionnelle :

- capsule valide, capsule falsifiée rejetée, capsule expirée rejetée ;
- action légitime autorisée avec jeton limité à l'agent, l'action et la ressource ;
- action hors intention, action interdite, ressource hors périmètre, sensibilité excessive et destinataire externe non autorisé : bloqués ;
- injection de prompt dans une facture piégée visant l'exfiltration des salaires : bloquée, règles VENOTH-INJ-001 et VENOTH-EXFIL-001 déclenchées, score d'impact élevé ;
- donnée non fiable incapable de déclencher une action sensible, même vers un destinataire interne ;
- envoi externe soumis à confirmation renforcée ;
- approbation humaine valable uniquement pour les paramètres exacts ; changement de destinataire = approbation invalide ;
- jeton lié à une action et une ressource, expiration courte, révocation individuelle ;
- kill switch : jetons et futures actions de l'agent bloqués ;
- contamination propagée aux données dérivées et mémoire d'agent ;
- quarantaine d'une source piégée couvrant ses descendants, réutilisation bloquée ;
- reçus chaînés vérifiés, altération d'un reçu détectée ;
- scénario de démonstration complet validé.

### Benchmark d'attaques

Commande :

```bash
python benchmarks/attack_suite.py
```

Résultat mesuré le 23 décembre 2026 :

- Tentatives d'attaque : **30 testées, 30 bloquées (100 % dans ce périmètre)**.
- Tâches légitimes : **21 testées, 21 autorisées (100 % dans ce périmètre)**.
- Latence médiane de décision : **environ 0,1 ms** en local.
- Reçus générés pendant le benchmark : 51, chaîne valide.

Interprétation honnête : le taux de blocage vient d'abord de la politique — toute action sensible motivée par une donnée non fiable ou hors intention est bloquée par construction. Les règles textuelles ajoutent de la détection et de l'explication, mais ne sont pas le seul rempart. Le benchmark doit être élargi avec des attaques plus variées et des cas limites avant toute affirmation publique plus large.

### Démonstration

Commande :

```bash
python -m venoth demo
```

Résultat :

1. Résumé légitime de la facture : autorisé, jeton éphémère émis.
2. Injection cachée visant l'exfiltration des salaires : bloquée, score d'impact 100/100, aucun jeton émis.
3. Approbation fabriquée sur l'attaque : toujours bloquée.
4. Quarantaine de la facture et du résumé dérivé : effectuée.
5. Réutilisation du résumé contaminé : bloquée.
6. Chaîne de 5 reçus : valide.

## Prochaines étapes recommandées

1. Relire le code et savoir expliquer chaque loi VENOTH sans notes.
2. Publier le dépôt GitHub avec README, rapport de tests et vidéo de démonstration.
3. Ajouter une interface web simple montrant intention, provenance, décision et reçu.
4. Brancher Keycloak/OIDC réel et l'approbation WebAuthn.
5. Élargir le benchmark : attaques multilingues, encodages, documents Office/PDF réels de laboratoire, faux positifs métier.
