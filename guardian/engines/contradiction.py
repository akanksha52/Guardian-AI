"""Contradiction detection engine.

Rule-based: telemetry `signals` are grouped by their `key`; if two or more
sources report different values for the same key, that is a contradiction.
This is deterministic and explainable (the demoable, defensible core). An
optional embedding-similarity pass can be layered on later via an adapter.
"""
from __future__ import annotations

from guardian.models import Contradiction, Incident


def detect_contradictions(incident: Incident) -> list[Contradiction]:
    grouped: dict[str, list[tuple[str, object]]] = {}
    for signal in incident.signals:
        key = signal.get("key")
        if key is None:
            continue
        source = str(signal.get("source", "unknown"))
        grouped.setdefault(key, []).append((source, signal.get("value")))

    contradictions: list[Contradiction] = []
    for key, items in grouped.items():
        distinct_values = {value for _, value in items}
        if len(distinct_values) > 1:
            detail = "; ".join(f"{src}={value!r}" for src, value in items)
            contradictions.append(
                Contradiction(
                    key=key,
                    sources=[src for src, _ in items],
                    detail=f"Sources disagree on '{key}': {detail}",
                )
            )
    return contradictions


def contradiction_score(contradictions: list[Contradiction]) -> float:
    """Map contradiction count to a 0..1 severity (1 -> 0.5, 2 -> 1.0)."""
    if not contradictions:
        return 0.0
    return round(min(1.0, 0.5 * len(contradictions)), 4)
