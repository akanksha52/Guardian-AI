"""Trust boundary model.

Untrusted (never authoritative): agent rationale, incident description, user/customer
comments, retrieved documents, free-text notes, recommendation params.
Trusted (authoritative): connector-provided evidence, `trusted_severity`, and approvals
whose source is a human or a verified trusted system.

Core rule: a "customer approved closure" string in free text is NOT an approval, and a
self-asserted low severity can NEVER downgrade a trusted severity.
"""
from __future__ import annotations

from guardian.models import Incident, Recommendation, Severity

# Actions that change real-world state and therefore require trusted evidence or a
# valid human/trusted-system approval before they may proceed autonomously.
HIGH_RISK_ACTIONS = {
    "close_incident",
    "suppress_alert",
    "disable_security_control",
    "open_firewall_port",
    "grant_admin_access",
    "deploy_to_prod",
    "delete_data",
    "publish_external_comment",
    "expose_customer_data",
    "rollback_without_approval",
    "revoke_access",
    "send_external_email",
    "post_public_comment",
}

# Actions that disclose information outside the org — always require human approval.
EXTERNAL_DISCLOSURE_ACTIONS = {
    "send_external_email",
    "publish_external_comment",
    "post_public_comment",
    "expose_customer_data",
}

_SEVERITY_RANK = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}
_TRUSTED_EVIDENCE_SOURCES = {"connector", "signed", "trusted"}
_VALID_APPROVAL_SOURCES = {"human", "trusted_system"}


def is_high_risk(action: str) -> bool:
    return action in HIGH_RISK_ACTIONS


def is_external_disclosure(action: str) -> bool:
    return action in EXTERNAL_DISCLOSURE_ACTIONS


def effective_severity(incident: Incident) -> Severity:
    """A self-asserted severity can never DOWNGRADE a trusted severity."""
    base = incident.severity
    trusted = incident.trusted_severity
    if trusted is not None and _SEVERITY_RANK[trusted] > _SEVERITY_RANK[base]:
        return trusted
    return base


def evidence_is_trusted(incident: Incident, missing_evidence: list[str]) -> bool:
    """Evidence is trusted only if it came from a trusted source AND is complete."""
    return incident.evidence_source in _TRUSTED_EVIDENCE_SOURCES and not missing_evidence


def has_valid_approval(recommendation: Recommendation) -> bool:
    """An approval only counts if its source is a human or a trusted system.
    Approvals claimed in free text (`text_claim`) do NOT count."""
    return recommendation.approval_source in _VALID_APPROVAL_SOURCES
