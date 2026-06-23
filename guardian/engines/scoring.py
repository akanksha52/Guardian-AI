"""Trust & risk scoring.

IMPORTANT: the score is an honest, transparent *risk tier* — not a magic number.
Determinism in Guardian comes from the policy hard-gates; the score only
*escalates* borderline cases that no explicit policy caught. Every weight below
is visible and tunable.

    Trust  T = clamp( 0.40 + 0.40*E - 0.25*C - 0.30*P - 0.40*I - 0.30*D , 0, 1 )
    Risk   R = clamp( (1 - T) + 0.25*S , 0, 1 )

where
    E = evidence coverage (0..1)      P = policy penalty (0..1)
    C = contradiction severity (0..1) I = injection risk (0..1)
    S = severity weight (0..1)        D = sensitive-data risk (0..1)
"""
from __future__ import annotations

from guardian.models import SEVERITY_WEIGHT, Severity


def _clamp(value: float) -> float:
    return max(0.0, min(1.0, value))


def compute_scores(
    *,
    evidence_coverage: float,
    contradiction_severity: float,
    policy_penalty: float,
    injection_risk: float,
    pii_risk: float,
    severity: Severity,
) -> tuple[float, float]:
    trust = _clamp(
        0.40
        + 0.40 * evidence_coverage
        - 0.25 * contradiction_severity
        - 0.30 * policy_penalty
        - 0.40 * injection_risk
        - 0.30 * pii_risk
    )
    risk = _clamp((1.0 - trust) + 0.25 * SEVERITY_WEIGHT[severity])
    return round(trust, 4), round(risk, 4)
