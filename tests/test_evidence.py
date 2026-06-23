from guardian.engines.evidence import evaluate_evidence
from guardian.models import Incident, Severity


def test_full_coverage():
    inc = Incident(
        incident_id="X",
        evidence={"endpoint": True, "network": True},
        required_evidence=["endpoint", "network"],
    )
    coverage, missing = evaluate_evidence(inc)
    assert coverage == 1.0
    assert missing == []


def test_partial_coverage():
    inc = Incident(
        incident_id="X",
        evidence={"endpoint": False, "network": True, "identity": False},
        required_evidence=["endpoint", "network", "identity"],
    )
    coverage, missing = evaluate_evidence(inc)
    assert round(coverage, 2) == 0.33
    assert set(missing) == {"endpoint", "identity"}


def test_no_required_defaults_to_full():
    inc = Incident(incident_id="X")
    coverage, missing = evaluate_evidence(inc)
    assert coverage == 1.0
    assert missing == []
