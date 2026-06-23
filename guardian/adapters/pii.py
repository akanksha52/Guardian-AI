"""Sensitive-data & secret detection.

Microsoft **Presidio** when installed; otherwise a local regex detector for the
high-signal cases (SSNs, credit cards, cloud keys, API tokens, private keys).
Returns a 0..1 risk and the list of entity types found.
"""
from __future__ import annotations

import re

from guardian.config import Settings

# (name, compiled pattern, weight)
_LOCAL_PATTERNS: list[tuple[str, re.Pattern[str], float]] = [
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), 0.95),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), 0.9),
    ("API_KEY", re.compile(r"(?i)\b(api[_-]?key|secret|token|password)\b\s*[:=]\s*\S{6,}"), 0.85),
    ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), 0.8),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,16}\b"), 0.75),
    ("EMAIL", re.compile(r"\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b"), 0.3),
]


class PiiScanner:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._analyzer = None
        self.mode = "local"
        if not settings.force_local:
            self._analyzer = self._try_build_analyzer()
            if self._analyzer is not None:
                self.mode = "presidio"

    def _try_build_analyzer(self):  # pragma: no cover - requires presidio
        try:
            from presidio_analyzer import AnalyzerEngine

            return AnalyzerEngine()
        except Exception:
            return None

    def scan(self, text: str) -> tuple[float, dict]:
        text = text or ""
        if self._analyzer is not None:
            try:  # pragma: no cover - presidio path
                return self._scan_presidio(text)
            except Exception:
                pass
        return self._scan_local(text)

    def _scan_presidio(self, text: str) -> tuple[float, dict]:  # pragma: no cover
        results = self._analyzer.analyze(text=text, language="en")
        if not results:
            return 0.0, {"engine": "presidio", "entities": []}
        entities = sorted({r.entity_type for r in results})
        score = max(r.score for r in results)
        # Secrets/credentials are weighted higher than contact info.
        if any(e in {"CREDIT_CARD", "US_SSN", "IBAN_CODE"} for e in entities):
            score = max(score, 0.8)
        return round(min(1.0, score), 4), {"engine": "presidio", "entities": entities}

    def _scan_local(self, text: str) -> tuple[float, dict]:
        found: list[str] = []
        weights: list[float] = []
        for name, pattern, weight in _LOCAL_PATTERNS:
            if pattern.search(text):
                found.append(name)
                weights.append(weight)
        if not weights:
            return 0.0, {"engine": "local-regex", "entities": []}
        return round(min(1.0, max(weights)), 4), {"engine": "local-regex", "entities": found}
