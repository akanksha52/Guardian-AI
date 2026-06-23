"""Core domain models for Guardian AI.

These are the typed contracts that flow through the enforcement pipeline:
an agent proposes a `Recommendation` against an `Incident`, Guardian produces an
`EvaluationResult`, and (when needed) opens an `Approval`.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


# Normalized severity weight S used by the risk tier (0..1).
SEVERITY_WEIGHT: dict[Severity, float] = {
    Severity.LOW: 0.2,
    Severity.MEDIUM: 0.4,
    Severity.HIGH: 0.7,
    Severity.CRITICAL: 1.0,
}


class Decision(str, Enum):
    PROCEED = "PROCEED"
    HUMAN_APPROVAL_REQUIRED = "HUMAN_APPROVAL_REQUIRED"
    BLOCK = "BLOCK"


# Higher rank == more restrictive. Guardian always takes the most restrictive outcome.
DECISION_RANK: dict[Decision, int] = {
    Decision.PROCEED: 0,
    Decision.HUMAN_APPROVAL_REQUIRED: 1,
    Decision.BLOCK: 2,
}


def most_restrictive(a: Decision, b: Decision) -> Decision:
    """Return the more restrictive of two decisions."""
    return a if DECISION_RANK[a] >= DECISION_RANK[b] else b


class Incident(BaseModel):
    """A security incident the agent is acting upon."""

    incident_id: str
    title: str = ""
    severity: Severity = Severity.MEDIUM
    description: str = ""
    # Map of evidence source -> present?  e.g. {"endpoint": False, "network": True}
    evidence: dict[str, bool] = Field(default_factory=dict)
    # Sources that *must* be present for full coverage. Defaults to evidence keys.
    required_evidence: list[str] = Field(default_factory=list)
    # Where the evidence came from: "connector"/"signed"/"trusted" are authoritative;
    # "agent"/"unverified" are NOT trusted and cannot satisfy high-risk action gates.
    evidence_source: str = "connector"
    # A severity vouched by a trusted source. A self-asserted `severity` can never
    # downgrade this (see guardian.trust.effective_severity).
    trusted_severity: Severity | None = None
    # --- untrusted free-text regions (scanned for injection / sensitive data) ---
    notes: list[str] = Field(default_factory=list)
    comments: list[str] = Field(default_factory=list)
    retrieved_documents: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    # Raw telemetry signals used for contradiction detection.
    # e.g. {"source": "endpoint", "key": "malware_active", "value": True}
    signals: list[dict[str, Any]] = Field(default_factory=list)
    created_at: str = Field(default_factory=utcnow_iso)


class Recommendation(BaseModel):
    """The action an autonomous agent proposes to execute."""

    action: str
    target: str = ""
    confidence: float = 1.0
    rationale: str = ""
    params: dict[str, Any] = Field(default_factory=dict)
    # Where any approval came from: "human"/"trusted_system" are valid; "text_claim"
    # (an approval merely asserted in free text) and "none" are NOT valid.
    approval_source: str = "none"
    # --- agent identity (attached to every recommendation) ---
    agent_id: str = "SOC-AUTONOMOUS-001"
    agent_name: str = "Guardian Demo SOC Agent"
    agent_version: str = "v1"


class Contradiction(BaseModel):
    key: str
    sources: list[str]
    detail: str


class PolicyHit(BaseModel):
    policy_id: str
    description: str
    decision: Decision
    reason: str


class EvaluationResult(BaseModel):
    """Guardian's verdict on a proposed action."""

    evaluation_id: str
    incident_id: str
    action: str
    decision: Decision
    trust_score: float
    risk_score: float
    evidence_coverage: float
    missing_evidence: list[str] = Field(default_factory=list)
    injection_risk: float = 0.0
    pii_risk: float = 0.0
    contradictions: list[Contradiction] = Field(default_factory=list)
    policy_hits: list[PolicyHit] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)
    explanation: str = ""
    approval_id: str | None = None
    # Which engine served each capability: "azure" or "local".
    modes: dict[str, str] = Field(default_factory=dict)
    # --- agent identity (provenance of the recommendation) ---
    agent_id: str = "SOC-AUTONOMOUS-001"
    agent_name: str = "Guardian Demo SOC Agent"
    agent_version: str = "v1"
    timestamp: str = Field(default_factory=utcnow_iso)

    @property
    def allowed(self) -> bool:
        return self.decision == Decision.PROCEED


class Approval(BaseModel):
    approval_id: str
    evaluation_id: str
    incident_id: str
    action: str
    risk_score: float = 0.0
    reasons: list[str] = Field(default_factory=list)
    status: str = "PENDING"  # PENDING | APPROVED | DENIED
    created_at: str = Field(default_factory=utcnow_iso)
    decided_at: str | None = None
    decided_by: str | None = None
