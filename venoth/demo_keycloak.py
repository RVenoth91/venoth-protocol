"""Démonstration CLI VENOTH v0.2 — Keycloak/OIDC réel.

Usage :
    python -m venoth.demo_keycloak

Variables d'environnement (valeurs par défaut = démonstration locale) :
    VENOTH_KEYCLOAK_URL     http://localhost:8080
    VENOTH_KEYCLOAK_REALM   venoth
    VENOTH_AGENT_CLIENT_ID  venoth-agent
    VENOTH_AGENT_SECRET     CHANGE-ME-venoth-agent-secret

Si Keycloak n'est pas démarré, la démonstration explique comment le
lancer avec Docker (voir docs/KEYCLOAK.md) et se termine proprement.
"""

from __future__ import annotations

import os
import sys

from .core import Sensitivity, create_intent
from .keycloak import KeycloakClient, KeycloakError, intent_claims

SECRET_LABORATOIRE = b"secret-de-laboratoire-venoth"


def _client() -> KeycloakClient:
    return KeycloakClient(
        os.environ.get("VENOTH_KEYCLOAK_URL", "http://localhost:8080"),
        os.environ.get("VENOTH_KEYCLOAK_REALM", "venoth"),
        client_id=os.environ.get("VENOTH_AGENT_CLIENT_ID", "venoth-agent"),
        client_secret=os.environ.get(
            "VENOTH_AGENT_SECRET", "CHANGE-ME-venoth-agent-secret"),
    )


def run_demo_keycloak() -> int:
    client = _client()
    print("=" * 72)
    print("PROTOCOLE VENOTH v0.2 — démonstration Keycloak/OIDC")
    print(f"Keycloak : {client.base_url}  realm : {client.realm}")
    print("=" * 72)

    try:
        discovery = client.discovery()
    except KeycloakError as exc:
        print(f"\nKeycloak n'est pas joignable : {exc}")
        print("\nPour démarrer le Keycloak de démonstration :")
        print("    cd deploy/keycloak")
        print("    docker compose up")
        print("Puis relancer :  python -m venoth.demo_keycloak")
        print("Guide complet : docs/KEYCLOAK.md")
        return 1
    print(f"\n1. Découverte OIDC OK — issuer : {discovery.get('issuer')}")

    capsule = create_intent(
        SECRET_LABORATOIRE,
        human_id="venoth.demo",
        agent_id="agent-support-01",
        goal="Résumer les factures fournisseurs du mois",
        allowed_actions=["summarize_invoice"],
        allowed_resources=["invoice:*"],
        max_sensitivity=Sensitivity.INTERNAL,
        forbidden_actions=["send_email", "export_data"],
    )
    print(f"2. Capsule d'intention signée : {capsule.capsule_id} "
          f"(humain : {capsule.human_id}, agent : {capsule.agent_id})")

    try:
        token = client.agent_token(
            scope="venoth:act",
            extra_claims=intent_claims(
                capsule, action="summarize_invoice",
                resource="invoice:2026-001"))
    except KeycloakError as exc:
        print(f"\nÉchec d'obtention du jeton d'agent : {exc}")
        print("Vérifiez que le realm « venoth » est importé et que le "
              "secret du client venoth-agent correspond "
              "(VENOTH_AGENT_SECRET). Voir docs/KEYCLOAK.md.")
        return 1
    print(f"3. Jeton d'agent obtenu (client_credentials) — sujet : "
          f"{token.subject}, durée de vie : {token.expires_in} s")
    print("   L'identité est celle du compte de service de l'agent, "
          "jamais celle de l'humain.")

    binding = client.authorize_with_intent(
        token.access_token, capsule,
        action="summarize_invoice", resource="invoice:2026-001",
        expected_audience="venoth-gateway")
    print(f"4. Action conforme (résumer invoice:2026-001) : "
          f"{'AUTORISÉE' if binding.allowed else 'REFUSÉE'} "
          f"— {'; '.join(binding.reasons)}")

    binding = client.authorize_with_intent(
        token.access_token, capsule,
        action="export_data", resource="invoice:2026-001",
        expected_audience="venoth-gateway")
    print(f"5. Action hors intention (exporter les données) : "
          f"{'AUTORISÉE' if binding.allowed else 'REFUSÉE'} "
          f"— {'; '.join(binding.reasons)}")

    client.revoke(token.access_token)
    binding = client.authorize_with_intent(
        token.access_token, capsule,
        action="summarize_invoice", resource="invoice:2026-001",
        expected_audience="venoth-gateway")
    print(f"6. Après révocation du jeton (kill switch IAM) : "
          f"{'AUTORISÉE' if binding.allowed else 'REFUSÉE'} "
          f"— {'; '.join(binding.reasons)}")

    print("\nVERDICT : identité d'agent Keycloak réelle, jeton lié à "
          "l'intention, hors-périmètre et révocation refusés.")
    return 0


if __name__ == "__main__":
    raise SystemExit(run_demo_keycloak())
