"""Protocole VENOTH v0.2 — intégration Keycloak / OIDC réelle.

Ce module branche VENOTH sur un vrai fournisseur d'identité Keycloak,
sans aucune dépendance externe (bibliothèque standard uniquement) :

1. découverte OIDC (``.well-known/openid-configuration``) ;
2. identité non humaine de l'agent via le flux ``client_credentials``
   (loi VENOTH n°1 : l'agent ne possède jamais l'identité d'un humain,
   il reçoit la sienne, celle d'un compte de service Keycloak) ;
3. validation d'un access token par introspection (RFC 7662) et
   lecture locale des claims du JWT (audience, expiration) ;
4. révocation de jeton (RFC 7009) : kill switch côté IAM ;
5. liaison jeton <-> capsule d'intention VENOTH : un jeton Keycloak
   n'autorise une action que si ses claims ``venoth_intent_id``,
   ``venoth_action`` et ``venoth_resource`` correspondent exactement
   à l'intention signée, à l'action et à la ressource demandées.

Limite assumée : la vérification cryptographique locale de la signature
JWT via JWKS (RS256) demanderait une implémentation RSA ; en v0.2, la
vérité sur la validité du jeton vient de l'introspection Keycloak
(RFC 7662), qui est la méthode recommandée pour les jetons d'agent
révocables. Le JWKS est récupérable via ``fetch_jwks()`` pour préparer
la v0.3 (validation locale RS256 + approbation WebAuthn).

Aucun secret n'est codé en dur : les identifiants clients sont fournis
par l'appelant (variables d'environnement recommandées).
"""

from __future__ import annotations

import base64
import fnmatch
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from .core import IntentCapsule


# ---------------------------------------------------------------------------
# Erreurs typées
# ---------------------------------------------------------------------------

class KeycloakError(Exception):
    """Erreur de base de l'intégration Keycloak VENOTH."""


class KeycloakUnreachable(KeycloakError):
    """Keycloak injoignable (réseau, DNS, serveur arrêté)."""


class KeycloakHTTPError(KeycloakError):
    """Keycloak a répondu avec un statut HTTP d'erreur."""

    def __init__(self, status: int, body: str, context: str) -> None:
        super().__init__(
            f"Keycloak a répondu HTTP {status} pendant {context} : {body[:300]}")
        self.status = status
        self.body = body
        self.context = context


class TokenRejected(KeycloakError):
    """Le jeton est invalide, expiré, révoqué ou hors intention."""

    def __init__(self, reasons: list[str]) -> None:
        super().__init__("jeton refusé : " + " ; ".join(reasons))
        self.reasons = reasons


# ---------------------------------------------------------------------------
# Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AgentToken:
    """Access token d'agent émis par Keycloak (identité non humaine)."""
    access_token: str
    token_type: str
    expires_in: int
    scope: str
    claims: Mapping[str, Any] = field(default_factory=dict)

    @property
    def subject(self) -> Optional[str]:
        return self.claims.get("sub")

    @property
    def expires_at(self) -> Optional[int]:
        exp = self.claims.get("exp")
        return int(exp) if exp is not None else None


@dataclass(frozen=True)
class IntentBinding:
    """Résultat de la liaison jeton Keycloak <-> intention VENOTH."""
    allowed: bool
    reasons: list[str]
    claims: Mapping[str, Any] = field(default_factory=dict)


def decode_jwt_claims(token: str) -> dict[str, Any]:
    """Lit les claims d'un JWT sans vérifier la signature.

    La signature est vérifiée par Keycloak via l'introspection ;
    cette lecture locale sert aux contrôles d'audience, d'expiration
    et de correspondance avec l'intention.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise TokenRejected(["jeton illisible (format JWT attendu)"])
    payload = parts[1]
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        claims = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise TokenRejected(["claims du jeton illisibles"]) from exc
    if not isinstance(claims, dict):
        raise TokenRejected(["claims du jeton illisibles"])
    return claims


def intent_claims(capsule: IntentCapsule, *, action: str,
                  resource: str) -> dict[str, str]:
    """Claims VENOTH à porter par le jeton d'agent pour une action.

    À injecter côté Keycloak via un mapper de protocole, ou transmis
    lors d'un token exchange : le jeton devient ainsi lié à une seule
    intention, une seule action et une seule ressource.
    """
    return {
        "venoth_intent_id": capsule.capsule_id,
        "venoth_action": action,
        "venoth_resource": resource,
        "venoth_human_id": capsule.human_id,
        "venoth_agent_id": capsule.agent_id,
    }


# ---------------------------------------------------------------------------
# Client OIDC Keycloak (stdlib uniquement)
# ---------------------------------------------------------------------------

class KeycloakClient:
    """Client OIDC minimal pour un realm Keycloak.

    Exemple :
        client = KeycloakClient(
            "http://localhost:8080", "venoth",
            client_id="venoth-agent", client_secret=os.environ["..."])
        token = client.agent_token(scope="venoth:act")
        binding = client.authorize_with_intent(
            token.access_token, capsule,
            action="summarize_invoice", resource="invoice:2026-001",
            expected_audience="venoth-gateway")
    """

    def __init__(self, base_url: str, realm: str, *,
                 client_id: str, client_secret: str,
                 timeout: float = 10.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.realm = realm
        self.client_id = client_id
        self._client_secret = client_secret
        self.timeout = timeout
        self._discovery: Optional[dict[str, Any]] = None

    # -- HTTP ---------------------------------------------------------

    def _request(self, url: str, *, context: str,
                 form: Optional[Mapping[str, str]] = None,
                 basic_auth: bool = False) -> dict[str, Any]:
        data = None
        headers = {"Accept": "application/json"}
        if form is not None:
            data = urllib.parse.urlencode(form).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if basic_auth:
            raw = f"{self.client_id}:{self._client_secret}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        request = urllib.request.Request(url, data=data, headers=headers,
                                         method="POST" if data else "GET")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                body = resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            raise KeycloakHTTPError(
                exc.code, exc.read().decode("utf-8", "replace"), context) from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise KeycloakUnreachable(
                f"Keycloak injoignable pendant {context} "
                f"({self.base_url}, realm {self.realm}) : {exc}") from exc
        if not body:
            return {}
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError as exc:
            raise KeycloakError(
                f"réponse Keycloak non JSON pendant {context}") from exc
        return parsed if isinstance(parsed, dict) else {"value": parsed}

    # -- Découverte OIDC ----------------------------------------------

    def discovery(self) -> dict[str, Any]:
        """Récupère (et met en cache) la découverte OIDC du realm."""
        if self._discovery is None:
            url = (f"{self.base_url}/realms/{self.realm}"
                   "/.well-known/openid-configuration")
            self._discovery = self._request(url, context="la découverte OIDC")
        return self._discovery

    def _endpoint(self, name: str, fallback_path: str) -> str:
        url = self.discovery().get(name)
        if isinstance(url, str) and url:
            return url
        return (f"{self.base_url}/realms/{self.realm}"
                f"/protocol/openid-connect/{fallback_path}")

    def fetch_jwks(self) -> dict[str, Any]:
        """Récupère le JWKS du realm (préparation validation RS256 v0.3)."""
        return self._request(self._endpoint("jwks_uri", "certs"),
                             context="la récupération du JWKS")

    # -- Jeton d'agent (identité non humaine) --------------------------

    def agent_token(self, *, scope: str = "venoth:act",
                    extra_claims: Optional[Mapping[str, str]] = None
                    ) -> AgentToken:
        """Obtient un access token via client_credentials.

        L'identité portée par le jeton est celle du compte de service
        du client « venoth-agent », jamais celle d'un humain.
        ``extra_claims`` permet de transmettre les claims VENOTH
        (voir ``intent_claims``) aux mappers de protocole qui les
        recopient dans le jeton ; un Keycloak sans mapper les ignore.
        """
        form = {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self._client_secret,
            "scope": scope,
        }
        if extra_claims:
            form.update({f"venoth_claim_{k}": v
                         for k, v in extra_claims.items()})
        payload = self._request(
            self._endpoint("token_endpoint", "token"),
            context="l'obtention du jeton d'agent", form=form)
        access_token = payload.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise KeycloakError(
                "réponse Keycloak sans access_token pour le jeton d'agent")
        try:
            claims = decode_jwt_claims(access_token)
        except TokenRejected:
            claims = {}
        return AgentToken(
            access_token=access_token,
            token_type=str(payload.get("token_type", "Bearer")),
            expires_in=int(payload.get("expires_in", 0)),
            scope=str(payload.get("scope", scope)),
            claims=claims,
        )

    # -- Introspection (RFC 7662) et révocation (RFC 7009) -------------

    def introspect(self, access_token: str) -> dict[str, Any]:
        """Introspection RFC 7662 : Keycloak dit si le jeton est actif.

        C'est le contrôle qui détecte les jetons révoqués ou expirés
        côté IAM, là où une simple lecture locale ne le peut pas.
        """
        return self._request(
            self._endpoint("introspection_endpoint", "token/introspect"),
            context="l'introspection du jeton",
            form={"token": access_token,
                  "token_type_hint": "access_token"},
            basic_auth=True)

    def revoke(self, access_token: str) -> None:
        """Révocation RFC 7009 : kill switch du jeton côté Keycloak."""
        self._request(
            self._endpoint("revocation_endpoint", "token/revoke"),
            context="la révocation du jeton",
            form={"token": access_token,
                  "token_type_hint": "access_token"},
            basic_auth=True)

    # -- Liaison jeton <-> intention VENOTH ----------------------------

    def authorize_with_intent(
        self, access_token: str, capsule: IntentCapsule, *,
        action: str, resource: str,
        expected_audience: Optional[str] = None,
        now: Optional[int] = None,
    ) -> IntentBinding:
        """Autorise une action seulement si le jeton Keycloak est actif
        ET lié exactement à cette intention, cette action, cette
        ressource.

        Contrôles, dans l'ordre :
        1. introspection Keycloak (jeton actif, non révoqué) ;
        2. expiration locale (claim ``exp``) ;
        3. audience (claim ``aud``) si ``expected_audience`` est fourni ;
        4. claims ``venoth_intent_id`` / ``venoth_action`` /
           ``venoth_resource`` conformes à la capsule et à la demande ;
        5. action et ressource dans le périmètre de l'intention signée.
        """
        current = int(time.time()) if now is None else now
        reasons: list[str] = []

        introspection = self.introspect(access_token)
        if not introspection.get("active"):
            return IntentBinding(
                False,
                ["jeton inactif selon Keycloak (expiré ou révoqué)"],
                introspection)

        try:
            claims = decode_jwt_claims(access_token)
        except TokenRejected as exc:
            return IntentBinding(False, exc.reasons, introspection)
        # Les claims d'introspection font foi s'ils sont présents.
        merged = {**claims, **{k: v for k, v in introspection.items()
                                if k != "active"}}

        exp = merged.get("exp")
        if exp is not None and current > int(exp):
            reasons.append("jeton expiré")
        if current > capsule.expires_at:
            reasons.append("capsule d'intention expirée")

        if expected_audience is not None:
            aud = merged.get("aud")
            audiences = aud if isinstance(aud, list) else [aud]
            if expected_audience not in audiences:
                reasons.append(
                    f"audience du jeton incorrecte (attendu : "
                    f"{expected_audience})")

        if merged.get("venoth_intent_id") != capsule.capsule_id:
            reasons.append("jeton non lié à cette capsule d'intention "
                           "(venoth_intent_id)")
        if merged.get("venoth_action") != action:
            reasons.append("jeton émis pour une autre action "
                           "(venoth_action)")
        if merged.get("venoth_resource") != resource:
            reasons.append("jeton émis pour une autre ressource "
                           "(venoth_resource)")

        if action in capsule.forbidden_actions:
            reasons.append(f"action interdite par l'intention : {action}")
        if action not in capsule.allowed_actions:
            reasons.append(f"action hors intention signée : {action}")
        if not any(fnmatch.fnmatch(resource, pattern)
                   for pattern in capsule.allowed_resources):
            reasons.append(f"ressource hors intention signée : {resource}")

        if reasons:
            return IntentBinding(False, reasons, merged)
        return IntentBinding(
            True,
            ["jeton Keycloak actif et lié à l'intention signée"],
            merged)
