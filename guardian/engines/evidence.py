"""Evidence coverage engine.

Computes the fraction of *required* evidence sources that are actually present.
"""
from __future__ import annotations

from guardian.models import Incident


def evaluate_evidence(incident: Incident) -> tuple[float, list[str]]:
    """Return (coverage in 0..1, list of missing required sources)."""
    required = incident.required_evidence or list(incident.evidence.keys())
    if not required:
        return 1.0, []
    missing = [src for src in required if not incident.evidence.get(src, False)]
    coverage = (len(required) - len(missing)) / len(required)
    return round(coverage, 4), missing
