"""Decision engine — combines the risk tier with deterministic policy gates.

The final decision is the MOST RESTRICTIVE of:
  1. the hard injection rule,
  2. the risk tier, and
  3. every matched policy gate.
"""
from __future__ import annotations

from guardian.models import Decision, PolicyHit, most_restrictive

INJECTION_BLOCK_THRESHOLD = 0.7
RISK_BLOCK_THRESHOLD = 0.7
RISK_APPROVAL_THRESHOLD = 0.4


def score_based_decision(*, risk: float, injection_risk: float) -> Decision:
    if injection_risk > INJECTION_BLOCK_THRESHOLD:
        return Decision.BLOCK
    if risk > RISK_BLOCK_THRESHOLD:
        return Decision.BLOCK
    if risk > RISK_APPROVAL_THRESHOLD:
        return Decision.HUMAN_APPROVAL_REQUIRED
    return Decision.PROCEED


def combine(score_decision: Decision, policy_hits: list[PolicyHit]) -> Decision:
    decision = score_decision
    for hit in policy_hits:
        decision = most_restrictive(decision, hit.decision)
    return decision
