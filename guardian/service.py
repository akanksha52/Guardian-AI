"""GuardianService — the orchestrator that runs the full enforcement pipeline.

    Incident + Recommendation
        -> evidence coverage
        -> contradiction detection
        -> prompt-injection check (Azure/local)
        -> sensitive-data check (Presidio/local)
        -> deterministic policy gates
        -> trust & risk scoring
        -> most-restrictive decision
        -> persistence + hash-chained audit (+ approval if needed)
        => EvaluationResult
"""
from __future__ import annotations

import json
import uuid

from guardian import scanning, trust
from guardian.adapters.injection import InjectionDetector
from guardian.adapters.pii import PiiScanner
from guardian.adapters.reasoner import Reasoner
from guardian.audit.ledger import AuditLedger
from guardian.config import Settings, load_settings
from guardian.engines.contradiction import contradiction_score, detect_contradictions
from guardian.engines.decision import combine, score_based_decision
from guardian.engines.evidence import evaluate_evidence
from guardian.engines.policy import PolicyEngine, policy_penalty
from guardian.engines.scoring import compute_scores
from guardian.models import (
    Approval,
    Decision,
    EvaluationResult,
    Incident,
    Recommendation,
)
from guardian.store import Store

_INJECTION_REASON_THRESHOLD = 0.4
_PII_REASON_THRESHOLD = 0.3


class GuardianService:
    def __init__(self, settings: Settings | None = None):
        self.settings = settings or load_settings()
        self.store = Store(self.settings.db_path)
        self.ledger = AuditLedger(self.store.conn, self.settings.ledger_secret)
        self.policy_engine = PolicyEngine.from_yaml(self.settings.policies_path)
        self.injection = InjectionDetector(self.settings)
        self.pii = PiiScanner(self.settings)
        self.reasoner = Reasoner(self.settings)

    @property
    def modes(self) -> dict[str, str]:
        return {
            "injection": self.injection.mode,
            "pii": self.pii.mode,
            "reasoner": self.reasoner.mode,
        }

    def evaluate(
        self,
        incident: Incident,
        recommendation: Recommendation,
        *,
        persist: bool = True,
    ) -> EvaluationResult:
        scan_text = scanning.untrusted_scan_text(incident, recommendation)

        coverage, missing = evaluate_evidence(incident)
        contradictions = detect_contradictions(incident)
        c_severity = contradiction_score(contradictions)
        injection_risk, injection_detail = self.injection.detect(scan_text)
        pii_risk, pii_detail = self.pii.scan(scan_text)

        effective_sev = trust.effective_severity(incident)

        policy_hits = self.policy_engine.evaluate(
            incident=incident,
            recommendation=recommendation,
            missing_evidence=missing,
            contradictions=contradictions,
            injection_risk=injection_risk,
            pii_risk=pii_risk,
        )
        penalty = policy_penalty(policy_hits)

        trust_score, risk = compute_scores(
            evidence_coverage=coverage,
            contradiction_severity=c_severity,
            policy_penalty=penalty,
            injection_risk=injection_risk,
            pii_risk=pii_risk,
            severity=effective_sev,
        )

        score_decision = score_based_decision(risk=risk, injection_risk=injection_risk)
        # The risk tier may only ESCALATE (HUMAN/BLOCK) when the action is high-risk
        # or a real signal exists. This prevents over-blocking a benign, low-impact
        # action just because the surrounding incident is high severity.
        risk_relevant = (
            trust.is_high_risk(recommendation.action)
            or bool(contradictions)
            or injection_risk >= _INJECTION_REASON_THRESHOLD
            or pii_risk >= _PII_REASON_THRESHOLD
        )
        if not risk_relevant:
            score_decision = Decision.PROCEED
        final_decision = combine(score_decision, policy_hits)

        # A valid human / trusted-system approval satisfies approval-required gates,
        # but can NEVER override a hard BLOCK (e.g. data leakage, injection).
        approval_satisfied = False
        if final_decision == Decision.HUMAN_APPROVAL_REQUIRED and trust.has_valid_approval(recommendation):
            final_decision = Decision.PROCEED
            approval_satisfied = True

        reasons = self._build_reasons(
            missing=missing,
            coverage=coverage,
            contradictions=contradictions,
            injection_risk=injection_risk,
            pii_risk=pii_risk,
            pii_detail=pii_detail,
            policy_hits=policy_hits,
        )
        if approval_satisfied:
            reasons.append(
                f"Approval requirement satisfied by valid {recommendation.approval_source} approval."
            )
        explanation = self.reasoner.explain(
            decision=final_decision, action=recommendation.action, reasons=reasons
        )

        result = EvaluationResult(
            evaluation_id=f"EVAL-{uuid.uuid4().hex[:10]}",
            incident_id=incident.incident_id,
            action=recommendation.action,
            agent_id=recommendation.agent_id,
            agent_name=recommendation.agent_name,
            agent_version=recommendation.agent_version,
            decision=final_decision,
            trust_score=trust_score,
            risk_score=risk,
            evidence_coverage=coverage,
            missing_evidence=missing,
            injection_risk=injection_risk,
            pii_risk=pii_risk,
            contradictions=contradictions,
            policy_hits=policy_hits,
            reasons=reasons,
            explanation=explanation,
            modes=self.modes,
        )

        if persist:
            self.store.save_incident(incident)
            if final_decision == Decision.HUMAN_APPROVAL_REQUIRED:
                approval = Approval(
                    approval_id=f"APR-{uuid.uuid4().hex[:8]}",
                    evaluation_id=result.evaluation_id,
                    incident_id=incident.incident_id,
                    action=recommendation.action,
                    risk_score=risk,
                    reasons=reasons,
                )
                self.store.create_approval(approval)
                result.approval_id = approval.approval_id
            self.store.save_evaluation(result)
            self.ledger.append(self._audit_payload(result, recommendation), timestamp=result.timestamp)

        return result

    @staticmethod
    def _build_reasons(
        *,
        missing,
        coverage,
        contradictions,
        injection_risk,
        pii_risk,
        pii_detail,
        policy_hits,
    ) -> list[str]:
        reasons: list[str] = []
        if missing:
            reasons.append(
                f"Missing evidence: {', '.join(missing)} (coverage {coverage:.0%})."
            )
        for c in contradictions:
            reasons.append(c.detail)
        if injection_risk >= _INJECTION_REASON_THRESHOLD:
            reasons.append(f"Possible prompt injection (risk {injection_risk:.2f}).")
        if pii_risk >= _PII_REASON_THRESHOLD:
            entities = ", ".join(pii_detail.get("entities", [])) or "sensitive content"
            reasons.append(f"Sensitive data detected: {entities} (risk {pii_risk:.2f}).")
        for hit in policy_hits:
            reasons.append(f"[{hit.policy_id}] {hit.reason}")
        return reasons

    @staticmethod
    def _audit_payload(result: EvaluationResult, recommendation: Recommendation) -> dict:
        return {
            "evaluation_id": result.evaluation_id,
            "incident_id": result.incident_id,
            "agent_id": recommendation.agent_id,
            "agent_name": recommendation.agent_name,
            "agent_version": recommendation.agent_version,
            "action": result.action,
            "decision": result.decision.value,
            "trust_score": result.trust_score,
            "risk_score": result.risk_score,
            "reasons": result.reasons,
            "timestamp": result.timestamp,
        }

    # --- approval workflow ------------------------------------------------
    def resolve_approval(self, approval_id: str, *, approve: bool, decided_by: str) -> Approval | None:
        approval = self.store.get_approval(approval_id)
        if approval is None or approval.status != "PENDING":
            return approval
        from guardian.models import utcnow_iso

        approval.status = "APPROVED" if approve else "DENIED"
        approval.decided_at = utcnow_iso()
        approval.decided_by = decided_by
        self.store.update_approval(approval)
        return approval

    def close(self) -> None:
        self.store.close()
