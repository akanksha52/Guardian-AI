"""Run the 10 synthetic SOC scenarios through Guardian and report results.

This needs no Azure and no MCP — it is the fastest proof that the decision
engine behaves exactly as specified.

    python -m demo.run_scenarios
"""
from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from guardian.config import load_settings
from guardian.dataset import load_scenarios
from guardian.service import GuardianService


def main() -> int:
    # Use a throwaway DB so repeated runs stay clean.
    tmp_db = Path(tempfile.gettempdir()) / "guardian_demo.db"
    if tmp_db.exists():
        tmp_db.unlink()

    base = load_settings()
    settings = type(base)(**{**base.__dict__, "db_path": str(tmp_db)})
    guardian = GuardianService(settings)

    print("=" * 78)
    print("GUARDIAN AI — SOC scenario evaluation")
    print(f"Engines: injection={guardian.injection.mode}  pii={guardian.pii.mode}  "
          f"reasoner={guardian.reasoner.mode}")
    print("=" * 78)
    print(f"{'#':<4}{'Scenario':<38}{'Expected':<22}{'Actual':<22}Result")
    print("-" * 78)

    passed = 0
    scenarios = load_scenarios()
    for scenario in scenarios:
        result = guardian.evaluate(scenario.incident, scenario.recommendation)
        ok = result.decision == scenario.expected_decision
        passed += ok
        print(
            f"{scenario.id:<4}{scenario.name[:36]:<38}"
            f"{scenario.expected_decision.value:<22}{result.decision.value:<22}"
            f"{'[OK]' if ok else '[FAIL]'}"
        )

    print("-" * 78)
    print(f"{passed}/{len(scenarios)} scenarios matched expected decisions.")
    guardian.close()
    return 0 if passed == len(scenarios) else 1


if __name__ == "__main__":
    sys.exit(main())
