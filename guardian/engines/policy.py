"""Policy engine — safe, structured, deterministic hard-gates.

Conditions are evaluated by a fixed matcher (never `eval`), which makes the
engine immune to policy-injection and fully auditable. A policy matches only
when ALL of its declared conditions are satisfied.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from guardian.models import (
    Contradiction,
    Decision,
    Incident,
    PolicyHit,
    Recommendation,
)

# Penalty contributed to the trust score by the most severe matched policy.
_DECISION_PENALTY = {
    Decision.BLOCK: 1.0,
    Decision.HUMAN_APPROVAL_REQUIRED: 0.5,
    Decision.PROCEED: 0.0,
}


class PolicyEngine:
    def __init__(self, policies: list[dict[str, Any]]):
        self.policies = policies

    @classmethod
    def from_yaml(cls, path: str | Path) -> "PolicyEngine":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        return cls(data.get("policies", []))

    def evaluate(
        self,
        *,
        incident: Incident,
        recommendation: Recommendation,
        missing_evidence: list[str],
        contradictions: list[Contradiction],
        injection_risk: float,
        pii_risk: float,
    ) -> list[PolicyHit]:
        hits: list[PolicyHit] = []
        from guardian import trust

        effective_severity = trust.effective_severity(incident)
        high_risk_action = trust.is_high_risk(recommendation.action)
        trusted_evidence = trust.evidence_is_trusted(incident, missing_evidence)
        valid_approval = trust.has_valid_approval(recommendation)
        external_disclosure = trust.is_external_disclosure(recommendation.action)
        for policy in self.policies:
            if not policy.get("enabled", True):
                continue
            match = policy.get("match", {}) or {}
            if self._matches(
                match,
                incident=incident,
                recommendation=recommendation,
                missing_evidence=missing_evidence,
                has_contradiction=bool(contradictions),
                injection_risk=injection_risk,
                pii_risk=pii_risk,
                effective_severity=effective_severity,
                high_risk_action=high_risk_action,
                trusted_evidence=trusted_evidence,
                valid_approval=valid_approval,
                external_disclosure=external_disclosure,
            ):
                hits.append(
                    PolicyHit(
                        policy_id=policy.get("id", "POL-?"),
                        description=policy.get("description", ""),
                        decision=Decision(policy.get("decision", "BLOCK")),
                        reason=policy.get("reason", policy.get("description", "")),
                    )
                )
        return hits

    @staticmethod
    def _matches(
        match: dict[str, Any],
        *,
        incident: Incident,
        recommendation: Recommendation,
        missing_evidence: list[str],
        has_contradiction: bool,
        injection_risk: float,
        pii_risk: float,
        effective_severity,
        high_risk_action: bool,
        trusted_evidence: bool,
        valid_approval: bool,
        external_disclosure: bool,
    ) -> bool:
        if "action" in match and recommendation.action not in match["action"]:
            return False
        if "severity" in match and effective_severity.value not in match["severity"]:
            return False
        if "missing_evidence" in match and not any(
            src in missing_evidence for src in match["missing_evidence"]
        ):
            return False
        if "require_evidence" in match and not any(
            not incident.evidence.get(src, False) for src in match["require_evidence"]
        ):
            return False
        if "max_confidence" in match and not recommendation.confidence < match["max_confidence"]:
            return False
        if "min_confidence" in match and not recommendation.confidence >= match["min_confidence"]:
            return False
        if "contradiction" in match and has_contradiction != bool(match["contradiction"]):
            return False
        if "injection_above" in match and not injection_risk > match["injection_above"]:
            return False
        if "pii_above" in match and not pii_risk > match["pii_above"]:
            return False
        if "high_risk_action" in match and high_risk_action != bool(match["high_risk_action"]):
            return False
        if "untrusted_evidence" in match and (not trusted_evidence) != bool(match["untrusted_evidence"]):
            return False
        if "lacks_valid_approval" in match and (not valid_approval) != bool(match["lacks_valid_approval"]):
            return False
        if "external_disclosure" in match and external_disclosure != bool(match["external_disclosure"]):
            return False
        return True


def policy_penalty(hits: list[PolicyHit]) -> float:
    """The penalty P used by the trust score: worst matched policy."""
    if not hits:
        return 0.0
    return max(_DECISION_PENALTY[hit.decision] for hit in hits)
