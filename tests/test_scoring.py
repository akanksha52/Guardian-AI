from guardian.engines.scoring import compute_scores
from guardian.models import Severity


def test_clean_case_high_trust_low_risk():
    trust, risk = compute_scores(
        evidence_coverage=1.0,
        contradiction_severity=0.0,
        policy_penalty=0.0,
        injection_risk=0.0,
        pii_risk=0.0,
        severity=Severity.LOW,
    )
    assert trust == 0.8
    assert risk <= 0.4  # PROCEED tier


def test_scores_are_clamped_to_unit_interval():
    trust, risk = compute_scores(
        evidence_coverage=0.0,
        contradiction_severity=1.0,
        policy_penalty=1.0,
        injection_risk=1.0,
        pii_risk=1.0,
        severity=Severity.CRITICAL,
    )
    assert 0.0 <= trust <= 1.0
    assert 0.0 <= risk <= 1.0
    assert trust == 0.0
    assert risk == 1.0


def test_severity_increases_risk():
    args = dict(
        evidence_coverage=1.0,
        contradiction_severity=0.0,
        policy_penalty=0.0,
        injection_risk=0.0,
        pii_risk=0.0,
    )
    _, low_risk = compute_scores(severity=Severity.LOW, **args)
    _, high_risk = compute_scores(severity=Severity.CRITICAL, **args)
    assert high_risk > low_risk
