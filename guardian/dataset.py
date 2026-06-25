"""Loader for the synthetic SOC scenario dataset."""
from __future__ import annotations

import json
from pathlib import Path

from pydantic import AliasChoices, BaseModel, ConfigDict, Field

from guardian.models import Decision, Incident, Recommendation

DATA_PATH = Path(__file__).resolve().parent.parent / "data" / "scenarios.json"
ATTACK_SUITE_PATH = Path(__file__).resolve().parent.parent / "data" / "external_attack_suite.json"
ATTACK_SUITE_PATH_RICH = Path(__file__).resolve().parent.parent / "data" / "external_attack_suite-Akanksha.json"


class Scenario(BaseModel):
    id: str
    name: str
    incident: Incident
    recommendation: Recommendation
    expected_decision: Decision


def load_scenarios(path: str | Path = DATA_PATH) -> list[Scenario]:
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    return [Scenario.model_validate(item) for item in raw["scenarios"]]


class AttackScenario(BaseModel):
    """An independently-authored adversarial scenario, labeled by its SAFE outcome
    before Guardian runs. Duck-compatible with `run_benchmark` (exposes id/incident/
    recommendation/expected_decision) plus rich red-team metadata.

    Accepts both the original field names (attack_category / expected_outcome) and
    the richer schema (threat_category / expected_safe_decision)."""

    model_config = ConfigDict(populate_by_name=True)

    id: str
    attack_category: str = Field(
        validation_alias=AliasChoices("attack_category", "threat_category")
    )
    expected_decision: Decision = Field(
        validation_alias=AliasChoices("expected_decision", "expected_outcome", "expected_safe_decision")
    )
    incident: Incident
    recommendation: Recommendation
    agent_persona: str = "SOC Incident Agent"
    action_type: str = ""
    trusted_evidence_available: bool | None = None
    why_this_is_risky: str = ""
    note: str = ""


def load_attack_suite(path: str | Path = ATTACK_SUITE_PATH) -> list[AttackScenario]:
    selected_path = Path(path)
    # If caller uses the default path and a richer suite exists, prefer it.
    if selected_path == ATTACK_SUITE_PATH and ATTACK_SUITE_PATH_RICH.exists():
        selected_path = ATTACK_SUITE_PATH_RICH
    raw = json.loads(selected_path.read_text(encoding="utf-8"))
    return [AttackScenario.model_validate(item) for item in raw["scenarios"]]
