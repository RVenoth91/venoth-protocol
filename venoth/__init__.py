"""Protocole VENOTH — Verified Execution for Non-human Operators with
Taint-tracking and Human intent.

Créé par Venoth RAJASEKARAN. Version de référence 0.2 (laboratoire, Keycloak/OIDC).
"""

from .core import (
    ActionRequest, AuthorizationResult, DataLabel, Decision, Evaluation,
    Finding, IntentCapsule, ProvenanceGraph, ReceiptLedger, Sensitivity,
    TokenIssuer, Trust, VenothGateway, approval_hash, blast_score,
    create_intent, evaluate, scan_text, verify_intent,
)
from .demo import run_demo

__version__ = "0.2.0"

__all__ = [
    "ActionRequest", "AuthorizationResult", "DataLabel", "Decision",
    "Evaluation", "Finding", "IntentCapsule", "ProvenanceGraph",
    "ReceiptLedger", "Sensitivity", "TokenIssuer", "Trust",
    "VenothGateway", "approval_hash", "blast_score", "create_intent",
    "evaluate", "run_demo", "scan_text", "verify_intent",
]
