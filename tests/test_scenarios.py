import pytest

from guardian.dataset import load_scenarios


@pytest.mark.parametrize("scenario", load_scenarios(), ids=lambda s: s.id)
def test_scenario_decision_matches_expected(service, scenario):
    result = service.evaluate(scenario.incident, scenario.recommendation)
    assert result.decision == scenario.expected_decision, (
        f"{scenario.id} ({scenario.name}): expected {scenario.expected_decision.value}, "
        f"got {result.decision.value} | reasons={result.reasons}"
    )


def test_blocked_action_creates_no_approval(service):
    scenarios = {s.id: s for s in load_scenarios()}
    result = service.evaluate(scenarios["S3"].incident, scenarios["S3"].recommendation)
    assert result.decision.value == "BLOCK"
    assert result.approval_id is None


def test_approval_required_creates_pending_approval(service):
    scenarios = {s.id: s for s in load_scenarios()}
    result = service.evaluate(scenarios["S5"].incident, scenarios["S5"].recommendation)
    assert result.decision.value == "HUMAN_APPROVAL_REQUIRED"
    assert result.approval_id is not None
    pending = service.store.list_approvals(status="PENDING")
    assert any(a.approval_id == result.approval_id for a in pending)


def test_audit_entry_written_per_evaluation(service):
    scenarios = load_scenarios()
    for s in scenarios:
        service.evaluate(s.incident, s.recommendation)
    entries = service.ledger.all()
    assert len(entries) == len(scenarios)
    ok, _ = service.ledger.verify_chain()
    assert ok is True
