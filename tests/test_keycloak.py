"""Tests v0.2 : intégration Keycloak/OIDC avec un faux serveur local.

Un serveur HTTP de test (http.server, thread local) simule les
endpoints Keycloak utilisés par VENOTH : découverte OIDC, token
(client_credentials), introspection (RFC 7662) et révocation
(RFC 7009). Aucun Docker ni réseau externe n'est nécessaire.
"""

from __future__ import annotations

import base64
import json
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from venoth.core import Sensitivity, create_intent
from venoth.keycloak import (
    KeycloakClient, KeycloakUnreachable, decode_jwt_claims, intent_claims,
)

SECRET = b"secret-de-laboratoire-venoth"
CLIENT_SECRET = "CHANGE-ME-venoth-agent-secret"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def make_jwt(claims: dict) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": "cle-de-test"}
    signing_input = (
        f"{_b64url(json.dumps(header).encode())}."
        f"{_b64url(json.dumps(claims).encode())}")
    # Signature fictive : dans ces tests, la vérité vient de
    # l'introspection simulée, comme en v0.2 réelle.
    return f"{signing_input}.{_b64url(b'signature-de-test')}"


class FakeKeycloak:
    """État du faux Keycloak : jetons émis, révoqués, claims VENOTH."""

    def __init__(self) -> None:
        self.tokens: dict[str, dict] = {}      # access_token -> claims
        self.revoked: set[str] = set()
        self.counter = 0

    def issue(self, form: dict) -> dict:
        self.counter += 1
        now = int(time.time())
        claims = {
            "iss": "http://keycloak.test/realms/venoth",
            "sub": "compte-de-service-venoth-agent",
            "aud": "venoth-gateway",
            "azp": "venoth-agent",
            "scope": form.get("scope", ["venoth:act"])[0],
            "iat": now,
            "exp": now + 120,
            "jti": f"jeton-{self.counter}",
        }
        # Les claims VENOTH transmis par la passerelle sont recopiés
        # dans le jeton, comme le feraient les mappers du realm.
        for key, values in form.items():
            if key.startswith("venoth_claim_"):
                claims[key.removeprefix("venoth_claim_")] = values[0]
        token = make_jwt(claims)
        self.tokens[token] = claims
        return {"access_token": token, "token_type": "Bearer",
                "expires_in": 120, "scope": claims["scope"]}


def make_handler(fake: FakeKeycloak, base_url_holder: dict):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):  # silence pendant les tests
            pass

        def _json(self, status: int, payload: dict) -> None:
            body = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _form(self) -> dict:
            length = int(self.headers.get("Content-Length", 0))
            raw = self.rfile.read(length).decode("utf-8")
            return urllib.parse.parse_qs(raw)

        def do_GET(self):  # noqa: N802 (API http.server)
            base = base_url_holder["base"]
            if self.path.endswith("/.well-known/openid-configuration"):
                self._json(200, {
                    "issuer": f"{base}/realms/venoth",
                    "token_endpoint":
                        f"{base}/realms/venoth/protocol/openid-connect/token",
                    "introspection_endpoint":
                        f"{base}/realms/venoth/protocol/openid-connect/token/introspect",
                    "revocation_endpoint":
                        f"{base}/realms/venoth/protocol/openid-connect/token/revoke",
                    "jwks_uri":
                        f"{base}/realms/venoth/protocol/openid-connect/certs",
                })
            elif self.path.endswith("/certs"):
                self._json(200, {"keys": [{"kid": "cle-de-test",
                                           "kty": "RSA", "alg": "RS256"}]})
            else:
                self._json(404, {"error": "not_found"})

        def do_POST(self):  # noqa: N802
            form = self._form()
            if self.path.endswith("/token/introspect"):
                token = form.get("token", [""])[0]
                claims = fake.tokens.get(token)
                active = bool(claims) and token not in fake.revoked \
                    and int(time.time()) <= int(claims["exp"])
                if active:
                    self._json(200, {"active": True, **claims})
                else:
                    self._json(200, {"active": False})
            elif self.path.endswith("/token/revoke"):
                fake.revoked.add(form.get("token", [""])[0])
                self._json(200, {})
            elif self.path.endswith("/token"):
                if form.get("grant_type", [""])[0] != "client_credentials" \
                        or form.get("client_secret", [""])[0] != CLIENT_SECRET:
                    self._json(401, {"error": "invalid_client"})
                    return
                self._json(200, fake.issue(form))
            else:
                self._json(404, {"error": "not_found"})

    return Handler


class KeycloakIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.fake = FakeKeycloak()
        cls.holder: dict = {}
        cls.server = ThreadingHTTPServer(
            ("127.0.0.1", 0), make_handler(cls.fake, cls.holder))
        cls.base_url = f"http://127.0.0.1:{cls.server.server_address[1]}"
        cls.holder["base"] = cls.base_url
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self) -> None:
        self.client = KeycloakClient(
            self.base_url, "venoth",
            client_id="venoth-agent", client_secret=CLIENT_SECRET)
        self.capsule = create_intent(
            SECRET,
            human_id="venoth.demo",
            agent_id="agent-support-01",
            goal="Résumer les factures fournisseurs du mois",
            allowed_actions=["summarize_invoice"],
            allowed_resources=["invoice:*"],
            max_sensitivity=Sensitivity.INTERNAL,
            forbidden_actions=["send_email", "export_data"],
        )

    def agent_token_for(self, action="summarize_invoice",
                        resource="invoice:2026-001"):
        return self.client.agent_token(
            scope="venoth:act",
            extra_claims=intent_claims(self.capsule, action=action,
                                       resource=resource))

    # -- Découverte et identité non humaine ---------------------------

    def test_decouverte_oidc(self) -> None:
        discovery = self.client.discovery()
        self.assertIn("/realms/venoth", discovery["issuer"])
        self.assertIn("token_endpoint", discovery)
        self.assertIn("introspection_endpoint", discovery)
        self.assertIn("revocation_endpoint", discovery)

    def test_jeton_agent_identite_non_humaine(self) -> None:
        token = self.agent_token_for()
        self.assertEqual(token.token_type, "Bearer")
        self.assertEqual(token.expires_in, 120)
        # Le sujet est le compte de service de l'agent, pas l'humain.
        self.assertEqual(token.subject, "compte-de-service-venoth-agent")
        self.assertNotEqual(token.subject, self.capsule.human_id)
        self.assertEqual(token.claims["venoth_intent_id"],
                         self.capsule.capsule_id)

    def test_mauvais_secret_client_refuse(self) -> None:
        client = KeycloakClient(self.base_url, "venoth",
                                client_id="venoth-agent",
                                client_secret="mauvais-secret")
        with self.assertRaises(Exception) as ctx:
            client.agent_token()
        self.assertIn("401", str(ctx.exception))

    def test_keycloak_injoignable_erreur_typee(self) -> None:
        client = KeycloakClient("http://127.0.0.1:1", "venoth",
                                client_id="venoth-agent",
                                client_secret=CLIENT_SECRET, timeout=2)
        with self.assertRaises(KeycloakUnreachable):
            client.discovery()

    # -- Flux complet : intention -> jeton -> autorisation ------------

    def test_flux_complet_action_conforme_autorisee(self) -> None:
        token = self.agent_token_for()
        binding = self.client.authorize_with_intent(
            token.access_token, self.capsule,
            action="summarize_invoice", resource="invoice:2026-001",
            expected_audience="venoth-gateway")
        self.assertTrue(binding.allowed, binding.reasons)

    def test_action_hors_intention_refusee(self) -> None:
        # Jeton lié au résumé, utilisé pour exfiltrer : refusé.
        token = self.agent_token_for()
        binding = self.client.authorize_with_intent(
            token.access_token, self.capsule,
            action="export_data", resource="invoice:2026-001",
            expected_audience="venoth-gateway")
        self.assertFalse(binding.allowed)
        self.assertTrue(any("venoth_action" in r or "hors intention" in r
                            for r in binding.reasons))

    def test_ressource_hors_intention_refusee(self) -> None:
        token = self.agent_token_for(resource="invoice:2026-001")
        binding = self.client.authorize_with_intent(
            token.access_token, self.capsule,
            action="summarize_invoice", resource="payroll:2026-12",
            expected_audience="venoth-gateway")
        self.assertFalse(binding.allowed)

    def test_audience_incorrecte_refusee(self) -> None:
        token = self.agent_token_for()
        binding = self.client.authorize_with_intent(
            token.access_token, self.capsule,
            action="summarize_invoice", resource="invoice:2026-001",
            expected_audience="autre-application")
        self.assertFalse(binding.allowed)
        self.assertTrue(any("audience" in r for r in binding.reasons))

    def test_jeton_revoque_refuse(self) -> None:
        token = self.agent_token_for()
        self.client.revoke(token.access_token)
        binding = self.client.authorize_with_intent(
            token.access_token, self.capsule,
            action="summarize_invoice", resource="invoice:2026-001",
            expected_audience="venoth-gateway")
        self.assertFalse(binding.allowed)
        self.assertTrue(any("inactif" in r for r in binding.reasons))

    def test_jeton_expire_refuse(self) -> None:
        token = self.agent_token_for()
        claims = self.fake.tokens[token.access_token]
        claims["exp"] = int(time.time()) - 10  # expiration forcée
        binding = self.client.authorize_with_intent(
            token.access_token, self.capsule,
            action="summarize_invoice", resource="invoice:2026-001",
            expected_audience="venoth-gateway")
        self.assertFalse(binding.allowed)

    def test_introspection_jeton_actif(self) -> None:
        token = self.agent_token_for()
        result = self.client.introspect(token.access_token)
        self.assertTrue(result["active"])
        self.assertEqual(result["azp"], "venoth-agent")

    def test_lecture_claims_jwt(self) -> None:
        token = self.agent_token_for()
        claims = decode_jwt_claims(token.access_token)
        self.assertEqual(claims["aud"], "venoth-gateway")
        self.assertEqual(claims["venoth_action"], "summarize_invoice")


if __name__ == "__main__":
    unittest.main()
