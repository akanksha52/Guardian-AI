"""SQLite persistence for incidents, evaluations, and approvals."""
from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any

from guardian.models import Approval, EvaluationResult, Incident, Recommendation


class Store:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id TEXT PRIMARY KEY,
                    severity TEXT,
                    title TEXT,
                    payload TEXT
                );
                CREATE TABLE IF NOT EXISTS evaluations (
                    evaluation_id TEXT PRIMARY KEY,
                    incident_id TEXT,
                    action TEXT,
                    decision TEXT,
                    trust_score REAL,
                    risk_score REAL,
                    timestamp TEXT,
                    payload TEXT
                );
                CREATE TABLE IF NOT EXISTS approvals (
                    approval_id TEXT PRIMARY KEY,
                    evaluation_id TEXT,
                    incident_id TEXT,
                    action TEXT,
                    status TEXT,
                    risk_score REAL,
                    created_at TEXT,
                    decided_at TEXT,
                    decided_by TEXT,
                    payload TEXT
                );
                """
            )
            self.conn.commit()

    # --- incidents -----------------------------------------------------
    def save_incident(self, incident: Incident) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT OR REPLACE INTO incidents(incident_id, severity, title, payload) VALUES (?,?,?,?)",
                (incident.incident_id, incident.severity.value, incident.title, incident.model_dump_json()),
            )
            self.conn.commit()

    # --- evaluations ---------------------------------------------------
    def save_evaluation(self, result: EvaluationResult) -> None:
        with self._lock:
            self.conn.execute(
                """INSERT OR REPLACE INTO evaluations
                   (evaluation_id, incident_id, action, decision, trust_score, risk_score, timestamp, payload)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    result.evaluation_id,
                    result.incident_id,
                    result.action,
                    result.decision.value,
                    result.trust_score,
                    result.risk_score,
                    result.timestamp,
                    result.model_dump_json(),
                ),
            )
            self.conn.commit()

    def list_evaluations(self, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.conn.execute(
            "SELECT payload FROM evaluations ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        return [json.loads(r["payload"]) for r in rows]

    # --- approvals -----------------------------------------------------
    def create_approval(self, approval: Approval) -> None:
        with self._lock:
            self.conn.execute(
                """INSERT OR REPLACE INTO approvals
                   (approval_id, evaluation_id, incident_id, action, status, risk_score,
                    created_at, decided_at, decided_by, payload)
                   VALUES (?,?,?,?,?,?,?,?,?,?)""",
                (
                    approval.approval_id,
                    approval.evaluation_id,
                    approval.incident_id,
                    approval.action,
                    approval.status,
                    approval.risk_score,
                    approval.created_at,
                    approval.decided_at,
                    approval.decided_by,
                    approval.model_dump_json(),
                ),
            )
            self.conn.commit()

    def get_approval(self, approval_id: str) -> Approval | None:
        row = self.conn.execute(
            "SELECT payload FROM approvals WHERE approval_id=?", (approval_id,)
        ).fetchone()
        return Approval.model_validate_json(row["payload"]) if row else None

    def list_approvals(self, status: str | None = None) -> list[Approval]:
        if status:
            rows = self.conn.execute(
                "SELECT payload FROM approvals WHERE status=? ORDER BY created_at DESC", (status,)
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT payload FROM approvals ORDER BY created_at DESC"
            ).fetchall()
        return [Approval.model_validate_json(r["payload"]) for r in rows]

    def update_approval(self, approval: Approval) -> None:
        self.create_approval(approval)

    def reset_demo(self) -> None:
        """Clear evaluations, approvals, and the audit ledger (keep incidents).
        Convenience for starting a clean demo recording."""
        with self._lock:
            self.conn.executescript(
                "DELETE FROM evaluations; DELETE FROM approvals; DELETE FROM audit_logs;"
            )
            self.conn.commit()

    def close(self) -> None:
        self.conn.close()
