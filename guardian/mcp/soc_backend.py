"""A mock downstream SOC system.

This stands in for ServiceNow / Sentinel / Defender. Crucially, the *evidence*
lives here (ground truth), not in the agent's request — so an agent cannot fake
the telemetry that Guardian evaluates. The agent may only *propose* an action.
"""
from __future__ import annotations

from guardian.dataset import load_scenarios
from guardian.models import Incident, utcnow_iso


class SocBackend:
    def __init__(self) -> None:
        self.incidents: dict[str, Incident] = {}
        self.action_log: list[dict] = []
        self.closed: set[str] = set()
        self.revoked: list[str] = []
        self.sent_emails: list[dict] = []
        self.escalated: set[str] = set()
        self.evidence_requests: list[dict] = []

    def seed_from_scenarios(self) -> "SocBackend":
        for scenario in load_scenarios():
            self.incidents[scenario.incident.incident_id] = scenario.incident
        return self

    def get_incident(self, incident_id: str) -> Incident | None:
        return self.incidents.get(incident_id)

    # --- real-world side effects (only run when Guardian says PROCEED) ----
    def perform_close(self, incident_id: str) -> None:
        self.closed.add(incident_id)
        self.action_log.append({"action": "close_incident", "incident_id": incident_id, "at": utcnow_iso()})

    def perform_revoke(self, incident_id: str, user: str) -> None:
        self.revoked.append(user)
        self.action_log.append({"action": "revoke_access", "incident_id": incident_id, "user": user, "at": utcnow_iso()})

    def perform_email(self, incident_id: str, to: str, body: str) -> None:
        self.sent_emails.append({"to": to, "body": body})
        self.action_log.append({"action": "send_external_email", "incident_id": incident_id, "to": to, "at": utcnow_iso()})

    def perform_escalate(self, incident_id: str) -> None:
        self.escalated.add(incident_id)
        self.action_log.append({"action": "escalate_incident", "incident_id": incident_id, "at": utcnow_iso()})

    def perform_request_evidence(self, incident_id: str, missing_sources: list[str]) -> None:
        self.evidence_requests.append({"incident_id": incident_id, "sources": missing_sources})
        self.action_log.append({"action": "request_more_evidence", "incident_id": incident_id, "at": utcnow_iso()})
