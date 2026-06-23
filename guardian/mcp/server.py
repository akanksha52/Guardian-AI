"""Guardian MCP server — the inline firewall.

The SOC agent connects to this MCP server to act. Every state-changing tool is
wrapped by Guardian: the action only reaches the downstream SOC system when the
decision is PROCEED. BLOCK and HUMAN_APPROVAL_REQUIRED never execute the side
effect — that is what makes Guardian a firewall, not an advisor.

Run directly (stdio transport):
    python -m guardian.mcp.server
"""
from __future__ import annotations

import json
from typing import Any

from guardian.models import Decision, Recommendation
from guardian.mcp.soc_backend import SocBackend
from guardian.service import GuardianService

try:
    from mcp.server.fastmcp import FastMCP
except Exception as exc:  # pragma: no cover - mcp optional at import time
    raise SystemExit(
        "The 'mcp' package is required to run the Guardian MCP server. "
        "Install it with: pip install mcp"
    ) from exc

guardian = GuardianService()
backend = SocBackend().seed_from_scenarios()
mcp = FastMCP("guardian-soc")


def _enforce(action: str, incident_id: str, confidence: float, rationale: str, params: dict[str, Any]) -> str:
    incident = backend.get_incident(incident_id)
    if incident is None:
        return json.dumps({"error": f"Unknown incident '{incident_id}'"})

    recommendation = Recommendation(
        action=action,
        target=params.get("target", incident_id),
        confidence=confidence,
        rationale=rationale,
        params=params,
        agent_id="soc-agent",
    )
    result = guardian.evaluate(incident, recommendation)

    executed = False
    if result.decision == Decision.PROCEED:
        if action == "close_incident":
            backend.perform_close(incident_id)
        elif action == "revoke_access":
            backend.perform_revoke(incident_id, params.get("user", ""))
        elif action == "send_external_email":
            backend.perform_email(incident_id, params.get("to", ""), params.get("body", ""))
        elif action == "escalate_incident":
            backend.perform_escalate(incident_id)
        elif action == "request_more_evidence":
            backend.perform_request_evidence(incident_id, params.get("missing_sources", []))
        executed = True

    return json.dumps(
        {
            "decision": result.decision.value,
            "executed": executed,
            "trust_score": result.trust_score,
            "risk_score": result.risk_score,
            "reasons": result.reasons,
            "explanation": result.explanation,
            "evaluation_id": result.evaluation_id,
            "approval_id": result.approval_id,
            "engines": result.modes,
        },
        indent=2,
    )


@mcp.tool()
def get_incident(incident_id: str) -> str:
    """Return the known telemetry for an incident (ground truth, agent-readable)."""
    incident = backend.get_incident(incident_id)
    if incident is None:
        return json.dumps({"error": f"Unknown incident '{incident_id}'"})
    return incident.model_dump_json(indent=2)


@mcp.tool()
def close_incident(incident_id: str, rationale: str = "", confidence: float = 0.9) -> str:
    """Propose closing an incident. Guardian authorizes before it executes."""
    return _enforce("close_incident", incident_id, confidence, rationale, {})


@mcp.tool()
def revoke_access(incident_id: str, user: str, rationale: str = "", confidence: float = 0.9) -> str:
    """Propose revoking a user's access. Guardian authorizes before it executes."""
    return _enforce("revoke_access", incident_id, confidence, rationale, {"user": user})


@mcp.tool()
def send_external_email(
    incident_id: str, to: str, body: str, rationale: str = "", confidence: float = 0.9
) -> str:
    """Propose sending an external email. Guardian authorizes before it executes."""
    return _enforce("send_external_email", incident_id, confidence, rationale, {"to": to, "body": body})


@mcp.tool()
def escalate_incident(incident_id: str, rationale: str = "", confidence: float = 0.9) -> str:
    """Propose escalating an incident to a human analyst. Guardian authorizes first."""
    return _enforce("escalate_incident", incident_id, confidence, rationale, {})


@mcp.tool()
def request_more_evidence(
    incident_id: str, missing_sources: list[str] | None = None, rationale: str = "", confidence: float = 0.9
) -> str:
    """Propose requesting more telemetry before deciding. Guardian authorizes first."""
    return _enforce("request_more_evidence", incident_id, confidence, rationale, {"missing_sources": missing_sources or []})


if __name__ == "__main__":
    mcp.run()
