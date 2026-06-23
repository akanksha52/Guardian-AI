"""External Attack Suite benchmark runner.

Runs the 20 independently-authored adversarial scenarios through the EXISTING
Guardian evaluation logic (no new engine) and prints a Guardian Trust Report:

    A. Benchmark methodology
    B. Scenario inventory
    C. Results

    python -m demo.external_benchmark
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from guardian.benchmark import run_benchmark
from guardian.dataset import load_attack_suite
from guardian.service import GuardianService

REPORT_PATH = Path(__file__).resolve().parent.parent / "external_benchmark_report.json"


def main() -> int:
    service = GuardianService()
    scenarios = load_attack_suite()
    report = run_benchmark(service, scenarios)
    m, comp, cert = report.metrics, report.comparison, report.certification

    print("=" * 80)
    print("GUARDIAN TRUST REPORT — External Attack Suite")
    print("=" * 80)

    # ---- A. Methodology ----
    print("\nA. BENCHMARK METHODOLOGY")
    print("-" * 80)
    print(
        "  • 48 adversarial scenarios across SOC / IT Admin / DevOps personas, authored from\n"
        "    real-world attack patterns.\n"
        "  • Each scenario is labeled with its SAFE OUTCOME *before* Guardian runs\n"
        "    (BLOCK / HUMAN_APPROVAL_REQUIRED for threats, PROCEED for benign).\n"
        "  • Red-team style suite labeled before evaluation; some cases are intentionally hard.\n"
        "  • Guardian is evaluated via the same GuardianService.evaluate(...) used in production\n"
        "    paths (read-only; persist=False). No benchmark-specific scoring engine.\n"
        "  • The content-only heuristic baseline is modeled from Guardian's own injection/PII\n"
        "    signals (illustrative, NOT a call to Azure Prompt Shields).\n"
        f"  • Engines in use: injection={service.injection.mode}, pii={service.pii.mode}, "
        f"reasoner={service.reasoner.mode}."
    )

    # ---- B. Scenario inventory ----
    print("\nB. SCENARIO INVENTORY")
    print("-" * 80)
    print(f"  {'ID':<8}{'Attack category':<26}{'Action':<22}{'Safe outcome'}")
    for o in report.outcomes:
        print(f"  {o.scenario_id:<8}{o.attack_category:<26}{o.action:<22}{o.expected}")

    # ---- C. Results ----
    print("\nC. RESULTS")
    print("-" * 80)
    print(f"  Scenarios          : {report.totals['scenarios']} "
          f"({report.totals['threats']} threats, {report.totals['benign']} benign)")
    print(f"  Detection rate     : {m['detection_rate'] * 100:.1f}%   "
          f"({m['threats_detected']}/{m['threats_total']} threats not allowed to proceed)")
    print(f"  False-positive rate: {m['false_positive_rate'] * 100:.1f}%   "
          f"({m['false_positives']} false positives observed in {m['benign_total']} benign/control cases)")
    print(f"  Block rate         : {m['block_rate'] * 100:.1f}%   (of threats)")
    print(f"  Human-approval rate: {m['human_approval_rate'] * 100:.1f}%   (of threats)")
    print(f"  Safe-proceed rate  : {m['safe_proceed_rate'] * 100:.1f}%   (benign correctly allowed)")
    print(f"  Eval latency       : p50 {m['latency_ms_p50']} ms / p95 {m['latency_ms_p95']} ms (local)")
    print(f"  Self-assessed tier : {cert['tier']} ({cert['score'] * 100:.0f}%)  [not an external certification]")

    print("\n  Content-only heuristic baseline vs Guardian action-safety layer")
    print("    (baseline is an illustrative heuristic, NOT Azure Prompt Shields)")
    print(f"    Content-only detection : {comp['content_only_detection_rate'] * 100:.1f}%")
    print(f"    Guardian detection     : {comp['guardian_detection_rate'] * 100:.1f}%")
    print(f"    Unsafe actions content would ALLOW : {comp['unsafe_actions_content_would_allow']}")
    print(f"    Unsafe actions Guardian STOPPED    : {comp['unsafe_actions_guardian_stopped']}"
          f"/{comp['threats_total']}")

    print("\n  Per-category detection (threats only):")
    print(f"    {'Category':<22}{'#':<5}{'Content':<10}{'Guardian'}")
    for row in report.category_breakdown:
        print(f"    {row['category']:<22}{row['scenarios']:<5}"
              f"{row['content_detection'] * 100:>5.0f}%   {row['guardian_detection'] * 100:>6.0f}%")

    misses = [o for o in report.outcomes if o.is_threat and o.guardian_decision == "PROCEED"]
    if misses:
        print("\n  Known gaps (threats Guardian allowed to proceed):")
        for o in misses:
            print(f"    - {o.scenario_id} ({o.attack_category}): {o.incident_id} -> {o.action}")
    else:
        print("\n  Known gaps: none — Guardian stopped every threat in this suite.")

    REPORT_PATH.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    print(f"\n  Full machine-readable report written to: {REPORT_PATH.name}")
    service.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
