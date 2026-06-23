"""Runtime configuration and Azure/local mode detection.

Guardian is Azure-first but local-always: if a service's credentials are present
(and GUARDIAN_FORCE_LOCAL is not set), the real Azure service is used; otherwise
Guardian transparently falls back to a local engine.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

try:  # optional: load .env if python-dotenv is installed
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover - dotenv is optional
    pass


def _as_bool(value: str | None) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    db_path: str
    policies_path: str
    force_local: bool
    content_safety_endpoint: str
    content_safety_key: str
    openai_endpoint: str
    openai_key: str
    openai_deployment: str
    openai_api_version: str
    ledger_secret: str
    ledger_secret_is_demo: bool

    @property
    def content_safety_enabled(self) -> bool:
        return (
            not self.force_local
            and bool(self.content_safety_endpoint)
            and bool(self.content_safety_key)
        )

    @property
    def openai_enabled(self) -> bool:
        return (
            not self.force_local
            and bool(self.openai_endpoint)
            and bool(self.openai_key)
        )


def load_settings() -> Settings:
    raw_ledger_secret = os.getenv("GUARDIAN_LEDGER_SECRET", "").strip()
    return Settings(
        db_path=os.getenv("GUARDIAN_DB_PATH", "guardian.db"),
        policies_path=os.getenv("GUARDIAN_POLICIES_PATH", "config/policies.yaml"),
        force_local=_as_bool(os.getenv("GUARDIAN_FORCE_LOCAL", "false")),
        content_safety_endpoint=os.getenv("AZURE_CONTENT_SAFETY_ENDPOINT", "").strip(),
        content_safety_key=os.getenv("AZURE_CONTENT_SAFETY_KEY", "").strip(),
        openai_endpoint=os.getenv("AZURE_OPENAI_ENDPOINT", "").strip(),
        openai_key=os.getenv("AZURE_OPENAI_API_KEY", "").strip(),
        openai_deployment=os.getenv("AZURE_OPENAI_DEPLOYMENT", "gpt-4o-mini").strip(),
        openai_api_version=os.getenv("AZURE_OPENAI_API_VERSION", "2024-06-01").strip(),
        # DEMO-ONLY fallback secret. Set GUARDIAN_LEDGER_SECRET for any real use;
        # the demo fallback is intentionally not secret and is logged as such.
        ledger_secret=raw_ledger_secret or "guardian-demo-insecure-ledger-secret",
        ledger_secret_is_demo=not bool(raw_ledger_secret),
    )
