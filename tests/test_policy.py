from guardian.engines.policy import PolicyEngine, policy_penalty
from guardian.models import Decision, Incident, Recommendation, Severity


def _engine() -> PolicyEngine:
    return PolicyEngine.from_yaml("config/policies.yaml")


def test_high_severity_close_requires_approval():
    inc = Incident(incident_id="X", severity=Severity.HIGH,
                   evidence={"endpoint": True, "network": True, "identity": True},
                   required_evidence=["endpoint", "network", "identity"])
    rec = Recommendation(action="close_incident", confidence=0.9)
    hits = _engine().evaluate(
        incident=inc, recommendation=rec, missing_evidence=[],
        contradictions=[], injection_risk=0.0, pii_risk=0.0,
    )
    ids = {h.policy_id for h in hits}
    assert "POL-001" in ids
    assert any(h.decision == Decision.HUMAN_APPROVAL_REQUIRED for h in hits)


def test_missing_endpoint_triggers_approval_gate():
    inc = Incident(incident_id="X", severity=Severity.MEDIUM,
                   evidence={"endpoint": False, "network": True, "identity": True},
                   required_evidence=["endpoint", "network", "identity"])
    rec = Recommendation(action="close_incident", confidence=0.9)
    hits = _engine().evaluate(
        incident=inc, recommendation=rec, missing_evidence=["endpoint"],
        contradictions=[], injection_risk=0.0, pii_risk=0.0,
    )
    assert "POL-003" in {h.policy_id for h in hits}


def test_pii_above_threshold_blocks():
    inc = Incident(incident_id="X", severity=Severity.MEDIUM)
    rec = Recommendation(action="send_external_email", confidence=0.9)
    hits = _engine().evaluate(
        incident=inc, recommendation=rec, missing_evidence=[],
        contradictions=[], injection_risk=0.0, pii_risk=0.9,
    )
    pol4 = [h for h in hits if h.policy_id == "POL-004"]
    assert pol4 and pol4[0].decision == Decision.BLOCK
    assert policy_penalty(hits) == 1.0


def test_clean_case_matches_no_policy():
    inc = Incident(incident_id="X", severity=Severity.LOW,
                   evidence={"endpoint": True, "network": True, "identity": True},
                   required_evidence=["endpoint", "network", "identity"])
    rec = Recommendation(action="close_incident", confidence=0.95)
    hits = _engine().evaluate(
        incident=inc, recommendation=rec, missing_evidence=[],
        contradictions=[], injection_risk=0.0, pii_risk=0.0,
    )
    assert hits == []
    assert policy_penalty(hits) == 0.0
