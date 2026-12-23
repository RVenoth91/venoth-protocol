# Contribuer au Protocole VENOTH

Merci de votre intérêt. VENOTH est un projet de recherche et de démonstration sur la sécurité des agents IA en entreprise, créé par Venoth RAJASEKARAN.

## Avant de proposer un changement

1. Ouvrez une issue décrivant le problème, le scénario d'attaque ou le cas métier.
2. N'utilisez jamais de données réelles, de secrets ou de documents d'entreprise dans les exemples.
3. Expliquez l'impact sur les trois lois VENOTH : identité d'agent séparée, donnée non fiable jamais instruction, action sensible prouvée/simulée/journalisée/révocable.

## Développement

```bash
python -m unittest discover -s tests -v
python benchmarks/attack_suite.py
python -m venoth demo
```

Toute modification du moteur de politique doit être accompagnée d'un test : un cas légitime qui reste autorisé et, si pertinent, un cas d'attaque qui reste bloqué.

## Transparence IA

Les contributions assistées par IA sont acceptées si elles sont relues, comprises et testées par la personne qui les propose. Indiquez simplement l'assistance dans la description de la pull request.
