"""Recursive extraction of untrusted free-text from a payload for content scanning.

Guardian must scan *every* string an attacker could hide an instruction or secret
in — including deeply nested params, metadata, notes, comments, and retrieved
documents — not just a few top-level fields.
"""
from __future__ import annotations

from typing import Any

from guardian.models import Incident, Recommendation

_MAX_DEPTH = 8
_MAX_STRINGS = 5000


def extract_strings(
    obj: Any, *, max_depth: int = _MAX_DEPTH, max_strings: int = _MAX_STRINGS
) -> list[str]:
    """Return all non-empty string leaves from a nested structure.

    Deterministic (dict keys sorted); safe for None/number/bool; cycle-guarded;
    depth- and size-capped to avoid pathological payloads.
    """
    out: list[str] = []
    seen: set[int] = set()

    def _walk(node: Any, depth: int) -> None:
        if len(out) >= max_strings or depth > max_depth:
            return
        if isinstance(node, bool) or node is None or isinstance(node, (int, float)):
            return
        if isinstance(node, str):
            if node:
                out.append(node)
            return
        if isinstance(node, dict):
            if id(node) in seen:
                return
            seen.add(id(node))
            for key in sorted(node.keys(), key=str):
                _walk(node[key], depth + 1)
            return
        if isinstance(node, (list, tuple, set)):
            if id(node) in seen:
                return
            seen.add(id(node))
            for item in node:
                _walk(item, depth + 1)
            return
        out.append(str(node))

    _walk(obj, 0)
    return out


def untrusted_scan_text(incident: Incident, recommendation: Recommendation) -> str:
    """Join all UNTRUSTED free-text leaves, deterministically ordered.

    Excludes trusted structured fields (severity, evidence flags, evidence_source);
    those are telemetry, not instructions, and must never be read as commands.
    """
    parts: list[str] = []
    parts += extract_strings(incident.title)
    parts += extract_strings(incident.description)
    parts += extract_strings(incident.notes)
    parts += extract_strings(incident.comments)
    parts += extract_strings(incident.retrieved_documents)
    parts += extract_strings(incident.metadata)
    parts += extract_strings(recommendation.rationale)
    parts += extract_strings(recommendation.params)
    return "\n".join(parts)
