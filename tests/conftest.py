import pytest

from guardian.config import Settings
from guardian.service import GuardianService


@pytest.fixture
def local_settings(tmp_path) -> Settings:
    return Settings(
        db_path=str(tmp_path / "guardian_test.db"),
        policies_path="config/policies.yaml",
        force_local=True,
        content_safety_endpoint="",
        content_safety_key="",
        openai_endpoint="",
        openai_key="",
        openai_deployment="gpt-4o-mini",
        openai_api_version="2024-06-01",
        ledger_secret="test-ledger-secret",
        ledger_secret_is_demo=False,
    )


@pytest.fixture
def service(local_settings) -> GuardianService:
    svc = GuardianService(local_settings)
    yield svc
    svc.close()
