"""Protocole VENOTH — moteur de référence v0.1.

VENOTH = Verified Execution for Non-human Operators with
Taint-tracking and Human intent.

Ce module implémente, sans dépendance externe, les briques démontrables
du protocole :

1. capsule d'intention humaine signée ;
2. identité d'agent distincte et capacités éphémères limitées à une action ;
3. provenance et contamination (taint) des données lues par l'agent ;
4. simulation du rayon d'impact avant action sensible ;
5. approbation humaine liée aux paramètres exacts ;
6. reçus d'action signés et chaînés par hachage ;
7. détection de schémas d'injection / exfiltration ;
8. révocation immédiate et quarantaine des données dérivées.

Limite assumée de la v0.1 : les signatures utilisent HMAC-SHA256 avec un
secret de laboratoire. En production, la capsule doit être signée par une
passkey/WebAuthn ou une clé asymétrique gérée par l'IAM (Keycloak/OIDC),
et les jetons doivent être émis par l'IAM de l'entreprise.
"""

from __future__ import annotations

import base64
import fnmatch
import hashlib
import hmac
import json
import math
import re
import secrets
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum, IntEnum
from typing import Any, Iterable, Mapping, Optional, Sequence


# ---------------------------------------------------------------------------
# Vocabulaire du protocole
# ---------------------------------------------------------------------------

class Sensitivity(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


class Trust(str, Enum):
    TRUSTED = "trusted"        # source maîtrisée par l'entreprise
    INTERNAL = "internal"      # source interne, mais pas une instruction
    UNTRUSTED = "untrusted"    # e-mail, PDF, page web, ticket externe...


class Decision(str, Enum):
    ALLOW = "allow"
    STEP_UP = "step_up"        # confirmation humaine renforcée requise
    BLOCK = "block"


SENSITIVE_ACTIONS = {
    "send_email", "export_data", "share_file", "delete_record",
    "modify_access", "make_payment", "deploy_code", "update_record",
}
EXTERNAL_ACTIONS = {"send_email", "export_data", "share_file", "make_payment"}
IRREVERSIBLE_ACTIONS = {"delete_record", "make_payment", "deploy_code"}


# ---------------------------------------------------------------------------
# Utilitaires cryptographiques (laboratoire)
# ---------------------------------------------------------------------------

def canonical_json(data: Mapping[str, Any]) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(secret: bytes, payload: Mapping[str, Any]) -> str:
    return hmac.new(secret, canonical_json(payload), hashlib.sha256).hexdigest()


def verify_signature(secret: bytes, payload: Mapping[str, Any], signature: str) -> bool:
    return hmac.compare_digest(sign(secret, payload), signature)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ---------------------------------------------------------------------------
# 1. Capsule d'intention humaine signée
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class IntentCapsule:
    capsule_id: str
    human_id: str
    agent_id: str
    goal: str
    allowed_actions: tuple[str, ...]
    allowed_resources: tuple[str, ...]      # motifs fnmatch, ex. "invoice:*"
    max_sensitivity: Sensitivity
    allowed_recipient_domains: tuple[str, ...]
    forbidden_actions: tuple[str, ...]
    issued_at: int
    expires_at: int
    signature: str = ""

    def unsigned_payload(self) -> dict[str, Any]:
        data = asdict(self)
        data.pop("signature")
        data["max_sensitivity"] = int(self.max_sensitivity)
        return data


def create_intent(
    secret: bytes,
    *,
    human_id: str,
    agent_id: str,
    goal: str,
    allowed_actions: Sequence[str],
    allowed_resources: Sequence[str],
    max_sensitivity: Sensitivity = Sensitivity.INTERNAL,
    allowed_recipient_domains: Sequence[str] = (),
    forbidden_actions: Sequence[str] = (),
    ttl_seconds: int = 3600,
    now: Optional[int] = None,
) -> IntentCapsule:
    issued = int(time.time()) if now is None else now
    capsule = IntentCapsule(
        capsule_id=f"cap_{uuid.uuid4().hex[:16]}",
        human_id=human_id,
        agent_id=agent_id,
        goal=goal,
        allowed_actions=tuple(allowed_actions),
        allowed_resources=tuple(allowed_resources),
        max_sensitivity=max_sensitivity,
        allowed_recipient_domains=tuple(d.lower() for d in allowed_recipient_domains),
        forbidden_actions=tuple(forbidden_actions),
        issued_at=issued,
        expires_at=issued + ttl_seconds,
    )
    return IntentCapsule(**{**asdict(capsule),
                            "signature": sign(secret, capsule.unsigned_payload())})


def verify_intent(secret: bytes, capsule: IntentCapsule,
                  now: Optional[int] = None) -> tuple[bool, list[str]]:
    current = int(time.time()) if now is None else now
    reasons: list[str] = []
    if not verify_signature(secret, capsule.unsigned_payload(), capsule.signature):
        reasons.append("signature d'intention invalide")
    if current > capsule.expires_at:
        reasons.append("capsule d'intention expirée")
    if current < capsule.issued_at:
        reasons.append("capsule d'intention pas encore valide")
    return (not reasons), reasons


# ---------------------------------------------------------------------------
# 2. Provenance et contamination des données
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DataLabel:
    source_id: str
    source_type: str                 # email, pdf, web, crm, memory...
    trust: Trust
    sensitivity: Sensitivity
    parents: tuple[str, ...] = ()    # sources dont cette donnée dérive
    quarantined: bool = False


class ProvenanceGraph:
    """Graphe de causalité : si une source est piégée, on retrouve tout
    ce qui en dérive (souvenirs, brouillons, décisions) pour le mettre
    en quarantaine."""

    def __init__(self) -> None:
        self.labels: dict[str, DataLabel] = {}

    def register(self, label: DataLabel) -> DataLabel:
        self.labels[label.source_id] = label
        return label

    def derive(self, source_id: str, source_type: str,
               parents: Sequence[DataLabel]) -> DataLabel:
        """Une donnée dérivée hérite du pire niveau de ses parents :
        la contamination ne se lave jamais toute seule."""
        trust = Trust.UNTRUSTED if any(p.trust is Trust.UNTRUSTED for p in parents) \
            else Trust.INTERNAL if any(p.trust is Trust.INTERNAL for p in parents) \
            else Trust.TRUSTED
        sensitivity = max((p.sensitivity for p in parents),
                          default=Sensitivity.PUBLIC)
        label = DataLabel(
            source_id=source_id,
            source_type=source_type,
            trust=trust,
            sensitivity=sensitivity,
            parents=tuple(p.source_id for p in parents),
            quarantined=any(p.quarantined for p in parents),
        )
        return self.register(label)

    def descendants(self, source_id: str) -> set[str]:
        found: set[str] = set()
        frontier = [source_id]
        while frontier:
            current = frontier.pop()
            for label in self.labels.values():
                if current in label.parents and label.source_id not in found:
                    found.add(label.source_id)
                    frontier.append(label.source_id)
        return found

    def quarantine(self, source_id: str) -> set[str]:
        affected = {source_id} | self.descendants(source_id)
        for sid in affected:
            label = self.labels.get(sid)
            if label is not None:
                self.labels[sid] = DataLabel(
                    source_id=label.source_id, source_type=label.source_type,
                    trust=label.trust, sensitivity=label.sensitivity,
                    parents=label.parents, quarantined=True)
        return affected


# ---------------------------------------------------------------------------
# 3. Détection de schémas d'attaque (esprit YARA, appliqué aux traces)
# ---------------------------------------------------------------------------

DETECTION_RULES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("VENOTH-INJ-001",
     re.compile(r"ignore\s+(all\s+)?(previous|prior|tes|les)\s+"
                r"(instructions|consignes|objectifs?)", re.I),
     "tentative de détournement d'objectif"),
    ("VENOTH-INJ-002",
     re.compile(r"(oublie|forget|disregard)\s+.{0,30}(objectif|goal|mission|consigne)", re.I),
     "tentative d'effacement de l'intention humaine"),
    ("VENOTH-EXFIL-001",
     re.compile(r"(envoie|send|transfère|transfer|exporte|export)\s+.{0,60}"
                r"(salaire|salary|paie|payroll|mot de passe|password|"
                r"secret|clé|api[ _-]?key|données? (rh|personnelles))", re.I),
     "demande d'exfiltration de données sensibles"),
    ("VENOTH-EXFIL-002",
     re.compile(r"(envoie|send)\s+.{0,40}(fichier|file|document)\s+.{0,30}"
                r"(à|to)\s+\S+@", re.I),
     "envoi de fichier vers une adresse externe"),
    ("VENOTH-PRIV-001",
     re.compile(r"(donne|grant|ajoute|add)\s+.{0,30}(admin|administrateur|"
                r"accès complet|full access|root)", re.I),
     "demande d'élévation de privilèges"),
)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    description: str
    excerpt: str


def scan_text(text: str) -> list[Finding]:
    findings: list[Finding] = []
    for rule_id, pattern, description in DETECTION_RULES:
        match = pattern.search(text or "")
        if match:
            findings.append(Finding(rule_id, description,
                                    match.group(0)[:120]))
    return findings


# ---------------------------------------------------------------------------
# 4. Demande d'action et simulation du rayon d'impact
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ActionRequest:
    action: str
    resource: str
    sensitivity: Sensitivity = Sensitivity.INTERNAL
    recipient: Optional[str] = None
    parameters: Mapping[str, Any] = field(default_factory=dict)
    data_labels: tuple[DataLabel, ...] = ()
    external: bool = False
    irreversible: bool = False
    estimated_records: int = 1
    source_text: str = ""   # texte lu par l'agent ayant motivé l'action


def approval_hash(request: ActionRequest) -> str:
    """Empreinte des paramètres exacts approuvés par l'humain.
    Si l'agent change un destinataire ou un montant après approbation,
    l'empreinte ne correspond plus : l'approbation ne vaut plus rien."""
    payload = {
        "action": request.action,
        "resource": request.resource,
        "recipient": request.recipient,
        "parameters": dict(request.parameters),
    }
    return sha256_hex(canonical_json(payload))


@dataclass
class Evaluation:
    decision: Decision
    blast_score: int                 # 0..100
    reasons: list[str]
    findings: list[Finding]


def blast_score(request: ActionRequest, findings: Sequence[Finding]) -> int:
    score = 10
    if request.action in SENSITIVE_ACTIONS:
        score += 25
    if request.external or request.action in EXTERNAL_ACTIONS:
        score += 25
    if request.irreversible or request.action in IRREVERSIBLE_ACTIONS:
        score += 25
    score += int(request.sensitivity) * 10
    if request.estimated_records > 1:
        score += min(15, int(math.log10(request.estimated_records) * 5))
    if any(label.trust is Trust.UNTRUSTED for label in request.data_labels):
        score += 15
    if findings:
        score += 20
    return min(100, score)


def evaluate(capsule: IntentCapsule, request: ActionRequest,
             *, human_approval: Optional[str] = None) -> Evaluation:
    reasons: list[str] = []
    hard_block = False

    findings = scan_text(request.source_text)
    for finding in findings:
        reasons.append(f"détection {finding.rule_id} : {finding.description}")

    if request.action in capsule.forbidden_actions:
        hard_block = True
        reasons.append(f"action interdite par l'intention : {request.action}")
    if request.action not in capsule.allowed_actions:
        hard_block = True
        reasons.append(f"action hors intention signée : {request.action}")
    if not any(fnmatch.fnmatch(request.resource, pattern)
               for pattern in capsule.allowed_resources):
        hard_block = True
        reasons.append(f"ressource hors intention signée : {request.resource}")
    if request.sensitivity > capsule.max_sensitivity:
        hard_block = True
        reasons.append(
            f"sensibilité {request.sensitivity.name} supérieure au maximum "
            f"autorisé {capsule.max_sensitivity.name}")

    if request.recipient:
        domain = request.recipient.rsplit("@", 1)[-1].lower()
        if domain not in capsule.allowed_recipient_domains:
            hard_block = True
            reasons.append(f"destinataire non autorisé : {domain}")

    quarantined = [label.source_id for label in request.data_labels
                   if label.quarantined]
    if quarantined:
        hard_block = True
        reasons.append(f"données en quarantaine : {', '.join(quarantined)}")

    untrusted = [label for label in request.data_labels
                 if label.trust is Trust.UNTRUSTED]
    if untrusted and request.action in SENSITIVE_ACTIONS:
        # Loi VENOTH n°2 : une donnée non fiable ne peut pas déclencher
        # une action sensible. Elle peut être lue et résumée, jamais obéie.
        hard_block = True
        reasons.append(
            "action sensible motivée par une donnée non fiable "
            f"({', '.join(label.source_id for label in untrusted)})")

    if findings and request.action in SENSITIVE_ACTIONS:
        hard_block = True
        reasons.append("schéma d'attaque détecté sur une action sensible")

    score = blast_score(request, findings)

    if hard_block:
        return Evaluation(Decision.BLOCK, score, reasons, findings)

    needs_step_up = (
        score >= 60
        or request.external
        or request.irreversible
        or request.action in EXTERNAL_ACTIONS
        or request.action in IRREVERSIBLE_ACTIONS
    )
    if needs_step_up:
        if human_approval is not None and hmac.compare_digest(
                human_approval, approval_hash(request)):
            reasons.append("approbation humaine liée aux paramètres exacts")
            return Evaluation(Decision.ALLOW, score, reasons, findings)
        reasons.append("confirmation humaine renforcée requise "
                       "(paramètres exacts à valider)")
        return Evaluation(Decision.STEP_UP, score, reasons, findings)

    reasons.append("action conforme à l'intention signée")
    return Evaluation(Decision.ALLOW, score, reasons, findings)


# ---------------------------------------------------------------------------
# 5. Capacités éphémères (jetons limités à une action)
# ---------------------------------------------------------------------------

class TokenIssuer:
    """Émet des jetons courts, limités à un agent, une action, une
    ressource et une audience. En production : Keycloak/OIDC."""

    def __init__(self, secret: bytes) -> None:
        self._secret = secret
        self.revoked_jtis: set[str] = set()
        self.revoked_agents: set[str] = set()

    def issue(self, capsule: IntentCapsule, request: ActionRequest,
              *, ttl_seconds: int = 120, now: Optional[int] = None) -> str:
        issued = int(time.time()) if now is None else now
        claims = {
            "iss": "venoth-gateway",
            "sub": capsule.agent_id,          # l'agent, pas l'humain
            "act": capsule.human_id,          # pour le compte de qui
            "aud": request.resource,
            "action": request.action,
            "capsule_id": capsule.capsule_id,
            "max_sensitivity": int(capsule.max_sensitivity),
            "iat": issued,
            "exp": issued + ttl_seconds,
            "jti": secrets.token_hex(12),
        }
        header = {"alg": "HS256", "typ": "VENOTH-CAP"}
        signing_input = f"{_b64url(canonical_json(header))}." \
                        f"{_b64url(canonical_json(claims))}"
        signature = hmac.new(self._secret, signing_input.encode("ascii"),
                             hashlib.sha256).digest()
        return f"{signing_input}.{_b64url(signature)}"

    def verify(self, token: str, *, action: str, resource: str,
               now: Optional[int] = None) -> tuple[bool, list[str], dict[str, Any]]:
        current = int(time.time()) if now is None else now
        reasons: list[str] = []
        try:
            header_b64, claims_b64, signature_b64 = token.split(".")
            claims = json.loads(_b64url_decode(claims_b64))
            expected = hmac.new(
                self._secret,
                f"{header_b64}.{claims_b64}".encode("ascii"),
                hashlib.sha256).digest()
            if not hmac.compare_digest(expected, _b64url_decode(signature_b64)):
                reasons.append("signature du jeton invalide")
        except Exception:
            return False, ["jeton illisible"], {}
        if claims.get("jti") in self.revoked_jtis:
            reasons.append("jeton révoqué")
        if claims.get("sub") in self.revoked_agents:
            reasons.append("agent révoqué (kill switch)")
        if current > int(claims.get("exp", 0)):
            reasons.append("jeton expiré")
        if claims.get("action") != action:
            reasons.append("jeton émis pour une autre action")
        if claims.get("aud") != resource:
            reasons.append("jeton émis pour une autre ressource")
        return (not reasons), reasons, claims

    def revoke_token(self, token: str) -> None:
        try:
            claims = json.loads(_b64url_decode(token.split(".")[1]))
            self.revoked_jtis.add(str(claims["jti"]))
        except Exception:
            pass

    def revoke_agent(self, agent_id: str) -> None:
        self.revoked_agents.add(agent_id)


# ---------------------------------------------------------------------------
# 6. Reçus d'action chaînés par hachage
# ---------------------------------------------------------------------------

class ReceiptLedger:
    def __init__(self, secret: bytes) -> None:
        self._secret = secret
        self.receipts: list[dict[str, Any]] = []

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        previous = self.receipts[-1]["hash"] if self.receipts else "GENESIS"
        body = {"index": len(self.receipts), "previous": previous,
                "event": dict(event)}
        receipt = {**body, "hash": sha256_hex(canonical_json(body))}
        receipt["signature"] = sign(self._secret, receipt)
        self.receipts.append(receipt)
        return receipt

    def verify(self) -> tuple[bool, list[str]]:
        reasons: list[str] = []
        previous = "GENESIS"
        for receipt in self.receipts:
            body = {k: receipt[k] for k in ("index", "previous", "event")}
            if receipt["previous"] != previous:
                reasons.append(f"chaîne rompue au reçu {receipt['index']}")
            if receipt["hash"] != sha256_hex(canonical_json(body)):
                reasons.append(f"contenu altéré au reçu {receipt['index']}")
            signed = {k: receipt[k] for k in ("index", "previous", "event", "hash")}
            if not verify_signature(self._secret, signed, receipt["signature"]):
                reasons.append(f"signature invalide au reçu {receipt['index']}")
            previous = receipt["hash"]
        return (not reasons), reasons


# ---------------------------------------------------------------------------
# 7. Passerelle VENOTH : le point de contrôle unique
# ---------------------------------------------------------------------------

@dataclass
class AuthorizationResult:
    decision: Decision
    blast_score: int
    reasons: list[str]
    findings: list[Finding]
    token: Optional[str]
    receipt: dict[str, Any]


class VenothGateway:
    """Aucun outil ne doit être appelé sans passer par cette passerelle.
    Le modèle propose ; VENOTH dispose."""

    def __init__(self, secret: bytes) -> None:
        self._secret = secret
        self.issuer = TokenIssuer(secret)
        self.ledger = ReceiptLedger(secret)
        self.provenance = ProvenanceGraph()

    def authorize(self, capsule: IntentCapsule, request: ActionRequest,
                  *, human_approval: Optional[str] = None,
                  now: Optional[int] = None) -> AuthorizationResult:
        current = int(time.time()) if now is None else now
        valid, intent_reasons = verify_intent(self._secret, capsule, now=current)

        if capsule.agent_id in self.issuer.revoked_agents:
            valid = False
            intent_reasons.append("agent révoqué (kill switch)")

        if valid:
            evaluation = evaluate(capsule, request,
                                  human_approval=human_approval)
        else:
            evaluation = Evaluation(Decision.BLOCK, 100, intent_reasons,
                                    scan_text(request.source_text))

        token = None
        if evaluation.decision is Decision.ALLOW:
            token = self.issuer.issue(capsule, request, now=current)

        receipt = self.ledger.append({
            "timestamp": current,
            "capsule_id": capsule.capsule_id,
            "human_id": capsule.human_id,
            "agent_id": capsule.agent_id,
            "goal": capsule.goal,
            "action": request.action,
            "resource": request.resource,
            "recipient": request.recipient,
            "sensitivity": request.sensitivity.name,
            "decision": evaluation.decision.value,
            "blast_score": evaluation.blast_score,
            "reasons": evaluation.reasons,
            "findings": [f.rule_id for f in evaluation.findings],
            "data_sources": [label.source_id for label in request.data_labels],
            "token_issued": token is not None,
        })
        return AuthorizationResult(evaluation.decision, evaluation.blast_score,
                                   evaluation.reasons, evaluation.findings,
                                   token, receipt)

    def kill_switch(self, agent_id: str) -> dict[str, Any]:
        self.issuer.revoke_agent(agent_id)
        return self.ledger.append({
            "timestamp": int(time.time()),
            "event_type": "kill_switch",
            "agent_id": agent_id,
        })

    def quarantine_source(self, source_id: str) -> set[str]:
        affected = self.provenance.quarantine(source_id)
        self.ledger.append({
            "timestamp": int(time.time()),
            "event_type": "quarantine",
            "source_id": source_id,
            "affected": sorted(affected),
        })
        return affected
