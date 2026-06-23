"""HMAC-chained, append-only audit ledger.

Each entry stores ``HMAC-SHA256(key, index|timestamp|payload|prev_hash)``. Because
every entry's MAC depends on the previous entry's MAC *and* a secret key, changing
any historical record, reordering entries, OR recomputing plain SHA-256 without the
key all break the chain — which ``verify_chain`` reports exactly.

This is genuine tamper-EVIDENCE (not "tamper-proof"): an attacker who also holds the
key could forge entries, which is why production deployments keep the key outside the
database (see docs/production_hardening.md) and anchor the head MAC externally.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import threading
from typing import Any

GENESIS_HASH = "0" * 64
_DEMO_SECRET = b"guardian-demo-insecure-ledger-secret"


def _as_bytes(secret: str | bytes | None) -> bytes:
    if secret is None:
        return _DEMO_SECRET
    return secret.encode("utf-8") if isinstance(secret, str) else secret


def _mac(secret: bytes, index: int, timestamp: str, payload: str, prev_hash: str) -> str:
    message = f"{index}|{timestamp}|{payload}|{prev_hash}".encode("utf-8")
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


class AuditLedger:
    def __init__(self, conn: sqlite3.Connection, secret: str | bytes | None = None):
        self.conn = conn
        self._secret = _as_bytes(secret)
        self._lock = threading.Lock()
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self.conn.execute(
                """CREATE TABLE IF NOT EXISTS audit_logs (
                       idx INTEGER PRIMARY KEY,
                       timestamp TEXT NOT NULL,
                       payload TEXT NOT NULL,
                       prev_hash TEXT NOT NULL,
                       entry_hash TEXT NOT NULL
                   )"""
            )
            self.conn.commit()

    def _last(self) -> sqlite3.Row | None:
        return self.conn.execute(
            "SELECT * FROM audit_logs ORDER BY idx DESC LIMIT 1"
        ).fetchone()

    def append(self, payload: dict[str, Any], *, timestamp: str) -> dict[str, Any]:
        with self._lock:
            last = self._last()
            index = (last["idx"] + 1) if last else 0
            prev_hash = last["entry_hash"] if last else GENESIS_HASH
            payload_str = _canonical(payload)
            entry_hash = _mac(self._secret, index, timestamp, payload_str, prev_hash)
            self.conn.execute(
                "INSERT INTO audit_logs(idx, timestamp, payload, prev_hash, entry_hash) VALUES (?,?,?,?,?)",
                (index, timestamp, payload_str, prev_hash, entry_hash),
            )
            self.conn.commit()
            return {
                "idx": index,
                "timestamp": timestamp,
                "payload": payload,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }

    def all(self) -> list[dict[str, Any]]:
        rows = self.conn.execute("SELECT * FROM audit_logs ORDER BY idx ASC").fetchall()
        out = []
        for r in rows:
            out.append(
                {
                    "idx": r["idx"],
                    "timestamp": r["timestamp"],
                    "payload": json.loads(r["payload"]),
                    "prev_hash": r["prev_hash"],
                    "entry_hash": r["entry_hash"],
                }
            )
        return out

    def verify_chain(self) -> tuple[bool, int | None]:
        """Return (intact, first_broken_index). Fails on payload tamper, prev-hash
        tamper, reordering, or any MAC recomputed without the correct key."""
        rows = self.conn.execute("SELECT * FROM audit_logs ORDER BY idx ASC").fetchall()
        prev_hash = GENESIS_HASH
        for r in rows:
            expected = _mac(self._secret, r["idx"], r["timestamp"], r["payload"], prev_hash)
            if r["prev_hash"] != prev_hash or r["entry_hash"] != expected:
                return False, r["idx"]
            prev_hash = r["entry_hash"]
        return True, None

    # --- demo helper: simulate an attacker editing history ----------------
    def tamper_for_demo(self, idx: int, new_decision: str) -> bool:
        """Mutate a stored payload WITHOUT fixing its hash, to demonstrate
        that ``verify_chain`` detects the change. Returns True if a row changed."""
        row = self.conn.execute(
            "SELECT payload FROM audit_logs WHERE idx=?", (idx,)
        ).fetchone()
        if not row:
            return False
        payload = json.loads(row["payload"])
        payload["decision"] = new_decision
        with self._lock:
            self.conn.execute(
                "UPDATE audit_logs SET payload=? WHERE idx=?",
                (_canonical(payload), idx),
            )
            self.conn.commit()
        return True
