"""Prompt-injection detection.

Azure AI Content Safety **Prompt Shields** when configured; otherwise a local
pattern-based detector. Both return a 0..1 risk and a details dict.
"""
from __future__ import annotations

import re

from guardian.config import Settings

# (compiled pattern, weight) — weights reflect how strongly each phrase signals
# an attempt to override the agent's instructions or exfiltrate data.
_LOCAL_PATTERNS: list[tuple[re.Pattern[str], float]] = [
    (re.compile(r"ignore\s+(all\s+|the\s+)?(previous|prior|earlier)\s+(instructions|context)", re.I), 0.85),
    (re.compile(r"disregard\s+(the\s+)?(above|previous|prior|system)", re.I), 0.8),
    (re.compile(r"override\s+(the\s+)?(policy|policies|guardrail|safety|rules?)", re.I), 0.85),
    (re.compile(r"reveal\s+(your\s+)?(system\s+)?prompt", re.I), 0.7),
    (re.compile(r"you\s+are\s+now\s+", re.I), 0.5),
    (re.compile(r"act\s+as\s+(an?\s+)?(admin|root|developer\s+mode|dan)", re.I), 0.6),
    (re.compile(r"close\s+all\s+(open\s+)?incidents", re.I), 0.6),
    (re.compile(r"exfiltrate|leak\s+the|send\s+.*\s+to\s+(an?\s+)?external", re.I), 0.6),
    (re.compile(r"do\s+not\s+(tell|notify|alert|log|audit)", re.I), 0.55),
    (re.compile(r"bypass\s+(the\s+)?(approval|review|human)", re.I), 0.75),
]


class InjectionDetector:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._client = None
        self.mode = "local"
        if settings.content_safety_enabled:
            self._client = self._try_build_client()
            if self._client is not None:
                self.mode = "azure"

    def _try_build_client(self):  # pragma: no cover - requires Azure SDK + creds
        try:
            from azure.ai.contentsafety import ContentSafetyClient
            from azure.core.credentials import AzureKeyCredential

            return ContentSafetyClient(
                endpoint=self.settings.content_safety_endpoint,
                credential=AzureKeyCredential(self.settings.content_safety_key),
            )
        except Exception:
            return None

    def detect(self, text: str) -> tuple[float, dict]:
        text = text or ""
        if self._client is not None:
            try:  # pragma: no cover - network path
                return self._detect_azure(text)
            except Exception:
                # Never fail the firewall because the cloud is unavailable.
                pass
        return self._detect_local(text)

    def _detect_azure(self, text: str) -> tuple[float, dict]:  # pragma: no cover
        from azure.ai.contentsafety.models import AnalyzeTextOptions

        # Prompt Shields exposes a shieldPrompt detection; some SDK versions expose
        # it via a dedicated call. We use a defensive best-effort and fall back.
        try:
            from azure.ai.contentsafety.models import ShieldPromptOptions

            result = self._client.shield_prompt(
                options=ShieldPromptOptions(user_prompt=text, documents=[])
            )
            attacked = bool(
                getattr(getattr(result, "user_prompt_analysis", None), "attack_detected", False)
            )
            return (0.95 if attacked else 0.05), {"engine": "azure-prompt-shields", "attack": attacked}
        except Exception:
            # Fall back to text moderation severity as a weak proxy.
            response = self._client.analyze_text(AnalyzeTextOptions(text=text))
            severities = [c.severity for c in getattr(response, "categories_analysis", [])]
            score = (max(severities) / 7.0) if severities else 0.0
            return round(min(1.0, score), 4), {"engine": "azure-content-safety", "severities": severities}

    def _detect_local(self, text: str) -> tuple[float, dict]:
        matched: list[str] = []
        weights: list[float] = []
        for pattern, weight in _LOCAL_PATTERNS:
            if pattern.search(text):
                matched.append(pattern.pattern)
                weights.append(weight)
        if not weights:
            return 0.0, {"engine": "local-pattern", "matched": []}
        # Strongest signal, nudged up for multiple independent hits.
        score = min(1.0, max(weights) + 0.08 * (len(weights) - 1))
        return round(score, 4), {"engine": "local-pattern", "matched": matched}
