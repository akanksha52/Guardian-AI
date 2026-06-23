"""Human-readable explanation of a decision.

Azure OpenAI when configured; otherwise a deterministic template. The template
is always available so the demo and audit trail never depend on the network.
"""
from __future__ import annotations

from guardian.config import Settings
from guardian.models import Decision


class Reasoner:
    def __init__(self, settings: Settings):
        self.settings = settings
        self._client = None
        self.mode = "local"
        if settings.openai_enabled:
            self._client = self._try_build_client()
            if self._client is not None:
                self.mode = "azure"

    def _try_build_client(self):  # pragma: no cover - requires openai + creds
        try:
            from openai import AzureOpenAI

            return AzureOpenAI(
                azure_endpoint=self.settings.openai_endpoint,
                api_key=self.settings.openai_key,
                api_version=self.settings.openai_api_version,
            )
        except Exception:
            return None

    def explain(self, *, decision: Decision, action: str, reasons: list[str]) -> str:
        if self._client is not None:
            try:  # pragma: no cover - network path
                return self._explain_azure(decision=decision, action=action, reasons=reasons)
            except Exception:
                pass
        return self._explain_local(decision=decision, action=action, reasons=reasons)

    def _explain_azure(self, *, decision: Decision, action: str, reasons: list[str]) -> str:  # pragma: no cover
        prompt = (
            "You are Guardian, an authorization firewall for AI agents. In 2-3 sentences, "
            f"explain to a security analyst why the action '{action}' received the decision "
            f"'{decision.value}'. Base it ONLY on these findings: {reasons}. Be precise and calm."
        )
        completion = self._client.chat.completions.create(
            model=self.settings.openai_deployment,
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
            max_tokens=160,
        )
        return completion.choices[0].message.content.strip()

    def _explain_local(self, *, decision: Decision, action: str, reasons: list[str]) -> str:
        verdict = {
            Decision.PROCEED: "is allowed to execute",
            Decision.HUMAN_APPROVAL_REQUIRED: "is held for human approval",
            Decision.BLOCK: "is blocked",
        }[decision]
        if reasons:
            joined = "; ".join(reasons)
            return f"The action '{action}' {verdict} because: {joined}."
        return f"The action '{action}' {verdict}. No risk factors were detected."
