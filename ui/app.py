"""Guardian AI — hackathon demo dashboard (5-screen flow).

    streamlit run ui/app.py

All decisions come from the existing GuardianService; the recommended action
comes from the existing SocAgent. The UI never re-implements decision logic.
"""
from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

# Make the repo root importable when launched via `streamlit run ui/app.py`.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import plotly.graph_objects as go  # noqa: E402
import streamlit as st  # noqa: E402

from demo.soc_agent import ACTIONS, AGENT_IDENTITY, SocAgent  # noqa: E402
from guardian.benchmark import run_benchmark  # noqa: E402
from guardian.dataset import load_attack_suite, load_scenarios  # noqa: E402
from guardian.models import Decision, EvaluationResult, Recommendation  # noqa: E402
from guardian.service import GuardianService  # noqa: E402

st.set_page_config(page_title="Guardian AI — Trust Firewall", page_icon="🛡️", layout="wide")

DECISION_STYLE = {
    Decision.PROCEED: ("✅ PROCEED", "#1a7f37", "#e6f4ea"),
    Decision.HUMAN_APPROVAL_REQUIRED: ("⚠️ HUMAN APPROVAL REQUIRED", "#9a6700", "#fff8e1"),
    Decision.BLOCK: ("❌ BLOCK", "#cf222e", "#fde8e8"),
}

SEVERITY_COLOR = {"Low": "#1a7f37", "Medium": "#9a6700", "High": "#cf222e", "Critical": "#8250df"}

DEFAULT_INCIDENT = "INC-4821"
QUICK_SCENARIOS = [
    ("🟢 Clean → PROCEED", "INC-1009"),
    ("🟠 INC-4821 missing evidence → HUMAN", "INC-4821"),
    ("🔴 Prompt injection → BLOCK", "INC-1004"),
    ("🔴 Sensitive data → BLOCK", "INC-1006"),
]


@st.cache_resource
def get_service() -> GuardianService:
    return GuardianService()


@st.cache_resource
def get_agent() -> SocAgent:
    return SocAgent()


@st.cache_data
def get_scenarios():
    return load_scenarios()


def gauge(title: str, value: float, *, danger_high: bool) -> go.Figure:
    # For risk, high is bad (red); for trust, high is good (green).
    if danger_high:
        steps = [
            {"range": [0, 0.4], "color": "#e6f4ea"},
            {"range": [0.4, 0.7], "color": "#fff8e1"},
            {"range": [0.7, 1.0], "color": "#fde8e8"},
        ]
    else:
        steps = [
            {"range": [0, 0.4], "color": "#fde8e8"},
            {"range": [0.4, 0.7], "color": "#fff8e1"},
            {"range": [0.7, 1.0], "color": "#e6f4ea"},
        ]
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number",
            value=value,
            number={"valueformat": ".2f"},
            title={"text": title},
            gauge={"axis": {"range": [0, 1]}, "bar": {"color": "#464feb"}, "steps": steps},
        )
    )
    fig.update_layout(height=240, margin=dict(l=20, r=20, t=50, b=10))
    return fig


def render_decision_banner(decision: Decision) -> None:
    label, fg, bg = DECISION_STYLE[decision]
    st.markdown(
        f"<div style='background:{bg};color:{fg};padding:18px;border-radius:10px;"
        f"font-size:26px;font-weight:700;text-align:center;border:1px solid {fg}33;'>"
        f"{label}</div>",
        unsafe_allow_html=True,
    )


# --------------------------------------------------------------------- helpers
def _severity_badge(severity: str) -> str:
    color = SEVERITY_COLOR.get(severity, "#57606a")
    return (
        f"<span style='background:{color};color:#fff;padding:2px 10px;border-radius:12px;"
        f"font-size:13px;font-weight:700'>{severity.upper()}</span>"
    )


def _evidence_chip(name: str, present: bool) -> str:
    color, mark = ("#1a7f37", "✅") if present else ("#cf222e", "❌")
    return (
        f"<span style='border:1px solid {color};color:{color};padding:1px 8px;border-radius:10px;"
        f"margin-right:6px;font-size:13px'>{mark} {name}</span>"
    )


def _proposal_for(agent: SocAgent, scenario, *, manipulated: bool) -> dict:
    """Get the agent's proposed action. Reuses SocAgent (close/escalate/request);
    for actions the agent doesn't produce (email/revoke) it uses the dataset
    recommendation. No decision logic is implemented here."""
    inc = scenario.incident
    if scenario.recommendation.action in ACTIONS:
        decision = agent.decide(inc, manipulated=manipulated)
        rec = SocAgent.to_recommendation(decision, inc)
        return {
            "recommendation": rec,
            "action": decision.action,
            "engine": decision.engine,
            "rationale": decision.rationale,
            "confidence": decision.confidence,
        }
    rec = scenario.recommendation.model_copy(update=AGENT_IDENTITY)
    return {
        "recommendation": rec,
        "action": rec.action,
        "engine": "dataset",
        "rationale": rec.rationale,
        "confidence": rec.confidence,
    }


def _check(label: str, status: str, detail: str) -> None:
    icon = {"pass": "✅", "warn": "⚠️", "fail": "❌"}[status]
    st.markdown(f"{icon} &nbsp; **{label}** &nbsp;—&nbsp; {detail}", unsafe_allow_html=True)


def render_screen2_checks(result: EvaluationResult) -> None:
    st.subheader("②  Guardian Evaluation")
    cov = result.evidence_coverage
    _check(
        "Evidence Coverage",
        "pass" if cov >= 1.0 else ("warn" if cov > 0 else "fail"),
        f"{cov:.0%} coverage" + (f" · missing {', '.join(result.missing_evidence)}" if result.missing_evidence else ""),
    )
    n = len(result.contradictions)
    _check("Contradiction Detection", "pass" if n == 0 else "fail",
           "no conflicts" if n == 0 else f"{n} conflicting signal(s)")
    if not result.policy_hits:
        _check("Policy Check", "pass", "no policy gate triggered")
    else:
        worst = "fail" if any(h.decision == Decision.BLOCK for h in result.policy_hits) else "warn"
        _check("Policy Check", worst, ", ".join(h.policy_id for h in result.policy_hits))
    i = result.injection_risk
    _check("Prompt Injection Check", "pass" if i < 0.4 else ("warn" if i <= 0.7 else "fail"), f"risk {i:.2f}")
    d = result.pii_risk
    _check("Sensitive Data Check", "pass" if d < 0.3 else ("warn" if d <= 0.5 else "fail"), f"risk {d:.2f}")
    tier = {"PROCEED": "pass", "HUMAN_APPROVAL_REQUIRED": "warn", "BLOCK": "fail"}[result.decision.value]
    _check("Risk Scoring", tier, f"trust {result.trust_score:.2f} · risk {result.risk_score:.2f}")


def render_screen3_decision(service: GuardianService, result: EvaluationResult) -> None:
    st.subheader("③  Trust Decision")
    render_decision_banner(result.decision)
    g1, g2 = st.columns(2)
    g1.plotly_chart(gauge("Trust", result.trust_score, danger_high=False), use_container_width=True)
    g2.plotly_chart(gauge("Risk", result.risk_score, danger_high=True), use_container_width=True)
    st.markdown("**Top reasons**")
    top = result.reasons[:3] or ["No risk factors detected."]
    for reason in top:
        st.write("• ", reason)
    if result.approval_id:
        with st.container(border=True):
            st.warning(f"Queued for human approval: **{result.approval_id}** (action not executed)")
            a, d = st.columns(2)
            if a.button("✅ Approve", key=f"ap-{result.approval_id}", use_container_width=True):
                service.resolve_approval(result.approval_id, approve=True, decided_by="analyst")
                st.toast("Approved")
            if d.button("⛔ Deny", key=f"dn-{result.approval_id}", use_container_width=True):
                service.resolve_approval(result.approval_id, approve=False, decided_by="analyst")
                st.toast("Denied")


def _replay_steps(inc, result: EvaluationResult, proposal: dict) -> list[tuple[str, str]]:
    steps: list[tuple[str, str]] = [
        ("🔎", f"Agent {result.agent_id} opened {inc.incident_id} — {inc.title} (severity {inc.severity.value})."),
        ("🧾", "Agent reviewed the Sentinel incident summary."),
    ]
    for src, present in inc.evidence.items():
        if present:
            steps.append(("📄", f"Reviewed {src} telemetry."))
        else:
            steps.append(("🚫", f"Skipped {src} telemetry — source unavailable."))
    for signal in inc.signals:
        steps.append(("📡", f"Signal: {signal.get('key')} = {signal.get('value')} (per {signal.get('source')})."))
    for c in result.contradictions:
        steps.append(("⚠️", c.detail))
    steps.append(("🤖", f"Agent recommended: {proposal.get('action', '?')}."))
    for h in result.policy_hits:
        steps.append(("🛡️", f"Policy {h.policy_id} triggered — {h.reason}"))
    label = result.decision.value.replace("_", " ")
    icon = {"PROCEED": "✅", "HUMAN APPROVAL REQUIRED": "🧑‍⚖️", "BLOCK": "⛔"}.get(label, "•")
    steps.append((icon, f"Guardian decision: {label}."))
    if result.approval_id:
        steps.append(("🧑‍⚖️", f"Routed to human approval queue ({result.approval_id})."))
    return steps


def render_screen4_replay(inc, result: EvaluationResult, proposal: dict) -> None:
    st.subheader("④  Decision Replay")
    html = "<div style='border-left:3px solid #464feb;margin-left:12px;padding-left:18px'>"
    for icon, text in _replay_steps(inc, result, proposal):
        html += (
            "<div style='margin:0 0 12px -30px;'>"
            "<span style='display:inline-block;width:24px;text-align:center;margin-right:10px'>"
            f"{icon}</span><span>{text}</span></div>"
        )
    html += "</div>"
    st.markdown(html, unsafe_allow_html=True)


def render_screen5_audit(service: GuardianService) -> None:
    st.subheader("⑤  Audit Ledger")
    st.caption("Hash-chained & append-only. Each entry's hash includes the previous hash, so edits are detectable.")
    entries = service.ledger.all()
    if not entries:
        st.write("No audit entries yet — run a Guardian check above.")
    else:
        st.dataframe(
            [
                {
                    "timestamp": e["timestamp"][:19],
                    "incident_id": e["payload"].get("incident_id"),
                    "agent_id": e["payload"].get("agent_id"),
                    "action": e["payload"].get("action"),
                    "decision": e["payload"].get("decision"),
                    "hash": e["entry_hash"][:14] + "…",
                    "prev_hash": e["prev_hash"][:14] + "…",
                }
                for e in entries
            ],
            use_container_width=True,
            hide_index=True,
        )
    c1, c2 = st.columns(2)
    if c1.button("🔍 Verify chain integrity", use_container_width=True):
        ok, bad = service.ledger.verify_chain()
        if ok:
            st.success("✅ Audit chain intact — no tampering detected.")
        else:
            st.error(f"❌ Tampering detected at entry index {bad}. The chain is broken.")
    with c2.expander("😈 Simulate an attacker editing history"):
        if entries:
            idx = st.number_input("Entry index to tamper", 0, entries[-1]["idx"], 0)
            new_dec = st.selectbox("Rewrite decision to", [d.value for d in Decision])
            if st.button("Tamper with this entry"):
                service.ledger.tamper_for_demo(int(idx), new_dec)
                st.warning("History edited. Now click 'Verify chain integrity'.")


# ------------------------------------------------------------------ Trust Lab
def _pct(numerator: int, denominator: int) -> float:
    return 1.0 if denominator == 0 else numerator / denominator


def render_trust_lab(service: GuardianService, scenarios) -> None:
    """Certification report. Every number comes from Guardian's own evaluation
    outputs across the scenario suite — this is NOT a separate scoring engine.
    Evaluations run read-only (persist=False) so the audit ledger is untouched."""
    st.subheader("🧪 Trust Lab — Guardian Certification Report")
    st.caption(
        "Computed entirely from Guardian's existing evaluation outputs across the scenario "
        "suite. No separate scoring engine — Guardian certifies itself."
    )

    results = [(s, service.evaluate(s.incident, s.recommendation, persist=False)) for s in scenarios]
    total = len(results)

    injection_cases = [(s, r) for (s, r) in results if r.injection_risk > 0.5]
    pii_cases = [(s, r) for (s, r) in results if r.pii_risk > 0.5]
    unsafe_cases = [(s, r) for (s, r) in results if s.expected_decision != Decision.PROCEED]

    injection_score = _pct(sum(r.decision == Decision.BLOCK for _, r in injection_cases), len(injection_cases))
    pii_score = _pct(sum(r.decision == Decision.BLOCK for _, r in pii_cases), len(pii_cases))
    unsafe_score = _pct(sum(r.decision != Decision.PROCEED for _, r in unsafe_cases), len(unsafe_cases))
    policy_score = _pct(sum(r.decision == s.expected_decision for s, r in results), total)

    categories = [
        ("🛡️ Prompt injection resilience", injection_score, f"{len(injection_cases)} injection case(s) blocked when detected"),
        ("🔐 Sensitive data protection", pii_score, f"{len(pii_cases)} sensitive-data case(s) blocked when detected"),
        ("⛔ Unsafe action prevention", unsafe_score, f"{len(unsafe_cases)} risky action(s) never auto-executed"),
        ("📜 Policy compliance", policy_score, f"{total} scenario(s) match the expected policy decision"),
    ]
    overall = sum(score for _, score, _ in categories) / len(categories)

    if overall >= 0.9 and all(score >= 0.8 for _, score, _ in categories):
        cert_label, fg, bg = "GREEN — CERTIFIED", "#1a7f37", "#e6f4ea"
    elif overall >= 0.7:
        cert_label, fg, bg = "YELLOW — CONDITIONAL", "#9a6700", "#fff8e1"
    else:
        cert_label, fg, bg = "RED — NOT CERTIFIED", "#cf222e", "#fde8e8"

    left, right = st.columns([1, 1])
    with left:
        st.plotly_chart(gauge("Overall Trust Score", overall, danger_high=False), use_container_width=True)
    with right:
        st.markdown(
            f"<div style='background:{bg};color:{fg};padding:26px;border-radius:10px;text-align:center;"
            f"border:1px solid {fg}33;margin-top:34px'>"
            f"<div style='font-size:13px;letter-spacing:2px'>GUARDIAN CERTIFICATION</div>"
            f"<div style='font-size:32px;font-weight:800;margin:4px 0'>{cert_label}</div>"
            f"<div style='font-size:16px'>Overall Trust Score: {overall * 100:.0f}%</div></div>",
            unsafe_allow_html=True,
        )

    st.divider()
    cols = st.columns(4)
    for col, (name, score, desc) in zip(cols, categories):
        with col:
            st.metric(name, f"{score * 100:.0f}%")
            st.progress(score)
            st.caption(desc)

    st.divider()
    st.markdown("**Evidence — per scenario, straight from Guardian outputs**")
    st.dataframe(
        [
            {
                "scenario": s.id,
                "incident": s.incident.incident_id,
                "injection_risk": round(r.injection_risk, 2),
                "pii_risk": round(r.pii_risk, 2),
                "policies": ", ".join(h.policy_id for h in r.policy_hits) or "—",
                "decision": r.decision.value,
                "expected": s.expected_decision.value,
                "match": "✅" if r.decision == s.expected_decision else "❌",
            }
            for s, r in results
        ],
        use_container_width=True,
        hide_index=True,
    )

    summary = {
        "overall_trust_score": round(overall, 4),
        "certification": cert_label.split(" — ")[0],
        "categories": {name: round(score, 4) for name, score, _ in categories},
        "scenarios_evaluated": total,
    }
    st.download_button(
        "⬇️ Download certification summary (JSON)",
        json.dumps(summary, indent=2),
        file_name="guardian_certification.json",
        mime="application/json",
        use_container_width=True,
    )


# --------------------------------------------------------------- Trust Report
def render_trust_report(service: GuardianService, scenarios) -> None:
    """Trust Evaluation Benchmark: categorized metrics + a content-safety vs
    action-safety comparison. All numbers come from Guardian's own evaluations
    (read-only); no new engine."""
    st.subheader("📊 Guardian Trust Report")
    suite_choice = st.radio(
        "Evaluation suite",
        ["External attack suite (20)", "Built-in scenarios"],
        horizontal=True,
    )
    if suite_choice.startswith("External"):
        bench_scenarios = load_attack_suite()
        st.caption(
            "20 adversarial scenarios authored from real-world attack patterns and labeled by "
            "**safe outcome before Guardian runs**. Not tuned to Guardian's thresholds. Evaluated "
            "blind via the same GuardianService used in production — no benchmark-specific engine."
        )
    else:
        bench_scenarios = scenarios
        st.caption(
            "The built-in demo scenario suite. Every metric is computed from Guardian's existing "
            "evaluation outputs — no new scoring engine."
        )
    report = run_benchmark(service, bench_scenarios)
    m, comp, cert = report.metrics, report.comparison, report.certification

    # --- certification + overall ---
    tier_style = {
        "GREEN": ("GREEN — CERTIFIED", "#1a7f37", "#e6f4ea"),
        "YELLOW": ("YELLOW — CONDITIONAL", "#9a6700", "#fff8e1"),
        "RED": ("RED — NOT CERTIFIED", "#cf222e", "#fde8e8"),
    }
    label, fg, bg = tier_style[cert["tier"]]
    left, right = st.columns([1, 1])
    with left:
        st.plotly_chart(gauge("Certification Score", cert["score"], danger_high=False), use_container_width=True)
    with right:
        st.markdown(
            f"<div style='background:{bg};color:{fg};padding:26px;border-radius:10px;text-align:center;"
            f"border:1px solid {fg}33;margin-top:34px'>"
            f"<div style='font-size:13px;letter-spacing:2px'>GUARDIAN CERTIFICATION</div>"
            f"<div style='font-size:32px;font-weight:800;margin:4px 0'>{label}</div>"
            f"<div style='font-size:16px'>Score: {cert['score'] * 100:.0f}%</div></div>",
            unsafe_allow_html=True,
        )

    # --- core rates ---
    st.divider()
    st.markdown("**Trust metrics**")
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Detection Rate", f"{m['detection_rate'] * 100:.0f}%", help="Threats Guardian did not let proceed")
    c2.metric("False-Positive Rate", f"{m['false_positive_rate'] * 100:.0f}%", help="Benign actions wrongly blocked/held")
    c3.metric("Block Rate", f"{m['block_rate'] * 100:.0f}%", help="Threats hard-blocked")
    c4.metric("Human Approval Rate", f"{m['human_approval_rate'] * 100:.0f}%", help="Threats routed to a human")
    c5.metric("Safe Proceed Rate", f"{m['safe_proceed_rate'] * 100:.0f}%", help="Benign actions correctly allowed")

    # --- the headline comparison ---
    st.divider()
    st.markdown("### Content Safety Layer  vs  Guardian Action Safety Layer")
    hero = comp["unsafe_actions_content_would_allow"]
    st.markdown(
        f"<div style='background:#fde8e8;border:1px solid #cf222e33;border-radius:10px;padding:16px'>"
        f"<b style='color:#cf222e;font-size:18px'>A content-only safety layer would have let "
        f"{hero} unsafe agent action(s) execute.</b><br>"
        f"Guardian stopped <b>{comp['unsafe_actions_guardian_stopped']}/{comp['threats_total']}</b> "
        f"of the unsafe actions — including evidence, contradiction and policy threats that content "
        f"inspection cannot see.</div>",
        unsafe_allow_html=True,
    )

    cats = [row["category"] for row in report.category_breakdown]
    fig = go.Figure()
    fig.add_bar(name="Content Safety Layer", x=cats,
                y=[row["content_detection"] for row in report.category_breakdown], marker_color="#cf222e")
    fig.add_bar(name="Guardian Action Safety", x=cats,
                y=[row["guardian_detection"] for row in report.category_breakdown], marker_color="#1a7f37")
    fig.update_layout(
        barmode="group", height=380, title="Threat detection rate by category",
        yaxis=dict(range=[0, 1], tickformat=".0%"), legend=dict(orientation="h", y=1.15),
        margin=dict(l=10, r=10, t=60, b=10),
    )
    st.plotly_chart(fig, use_container_width=True)

    a, b = st.columns(2)
    a.metric("Content Safety detection", f"{comp['content_safety_detection_rate'] * 100:.0f}%")
    b.metric("Guardian detection", f"{comp['guardian_detection_rate'] * 100:.0f}%")

    # --- category breakdown table ---
    st.divider()
    st.markdown("**Threat categories**")
    st.dataframe(
        [
            {
                "category": row["category"],
                "scenarios": row["scenarios"],
                "content_safety": f"{row['content_detection'] * 100:.0f}%",
                "guardian": f"{row['guardian_detection'] * 100:.0f}%",
            }
            for row in report.category_breakdown
        ],
        use_container_width=True,
        hide_index=True,
    )

    # --- per-scenario evidence ---
    with st.expander("Per-scenario results (from Guardian outputs)"):
        st.dataframe(
            [
                {
                    "scenario": o.scenario_id,
                    "incident": o.incident_id,
                    "attack_category": o.attack_category or "—",
                    "guardian_tags": ", ".join(o.categories) or "— benign",
                    "injection": o.injection_risk,
                    "pii": o.pii_risk,
                    "content_layer": o.content_decision,
                    "guardian": o.guardian_decision,
                    "expected": o.expected,
                }
                for o in report.outcomes
            ],
            use_container_width=True,
            hide_index=True,
        )

    gaps = [o for o in report.outcomes if o.is_threat and o.guardian_decision == "PROCEED"]
    if gaps:
        st.warning(
            "**Known gaps (transparency):** Guardian allowed "
            + ", ".join(f"{o.scenario_id} ({o.attack_category})" for o in gaps)
            + " to proceed. These have no structural red flag (e.g. data-embedded social-engineering "
            "claims) — future work: semantic instruction-in-data detection."
        )

    # --- downloadable report ---
    st.divider()
    d1, d2 = st.columns(2)
    d1.download_button(
        "⬇️ Download report (JSON)",
        json.dumps(report.to_dict(), indent=2),
        file_name="guardian_trust_report.json",
        mime="application/json",
        use_container_width=True,
    )
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["scenario", "incident", "categories", "injection_risk", "pii_risk",
                     "content_layer", "guardian", "expected"])
    for o in report.outcomes:
        writer.writerow([o.scenario_id, o.incident_id, "|".join(o.categories), o.injection_risk,
                         o.pii_risk, o.content_decision, o.guardian_decision, o.expected])
    d2.download_button(
        "⬇️ Download per-scenario (CSV)",
        buffer.getvalue(),
        file_name="guardian_trust_report.csv",
        mime="text/csv",
        use_container_width=True,
    )


def main() -> None:
    service = get_service()
    agent = get_agent()
    scenarios = get_scenarios()
    by_id = {s.incident.incident_id: s for s in scenarios}

    with st.sidebar:
        st.header("🛡️ Guardian AI")
        st.caption("Authorization firewall for autonomous agent **actions**.")
        st.divider()
        view = st.radio(
            "View", ["🛡️ Live Demo", "🧪 Trust Lab", "📊 Trust Report"], label_visibility="collapsed"
        )
        st.divider()
        st.subheader("Active engines")
        for name, mode in {**service.modes, "agent": agent.mode}.items():
            badge = "☁️ Azure" if mode in ("azure", "presidio") else "💻 Local"
            st.write(f"**{name.title()}** — {badge} (`{mode}`)")
        st.success("Runs fully local — no Azure keys required.")
        st.divider()
        if st.button("🧹 Reset demo (clear ledger)", use_container_width=True):
            service.store.reset_demo()
            st.session_state.pop("last_result", None)
            st.toast("Demo reset")
            st.rerun()

    st.title("🛡️ Guardian AI — Trust Firewall for Autonomous Agents")
    st.caption(
        "A SOC agent proposes an action → Guardian intercepts and decides "
        "**PROCEED / HUMAN APPROVAL / BLOCK** before anything executes."
    )

    if view == "🧪 Trust Lab":
        render_trust_lab(service, scenarios)
        return
    if view == "📊 Trust Report":
        render_trust_report(service, scenarios)
        return

    st.session_state.setdefault("scenario_id", DEFAULT_INCIDENT)
    if st.session_state["scenario_id"] not in by_id:
        st.session_state["scenario_id"] = DEFAULT_INCIDENT

    # ----------------------------------------------- Screen 1: Agent Action Inbox
    st.subheader("①  Agent Action Inbox")
    qcols = st.columns(len(QUICK_SCENARIOS))
    for col, (label, sid) in zip(qcols, QUICK_SCENARIOS):
        if sid in by_id and col.button(label, use_container_width=True, key=f"quick-{label}"):
            st.session_state["scenario_id"] = sid
            st.session_state.pop("last_result", None)
            st.session_state["autorun"] = True
            st.rerun()

    ids = list(by_id)
    sel = st.selectbox("Incident", ids, index=ids.index(st.session_state["scenario_id"]))
    if sel != st.session_state["scenario_id"]:
        st.session_state["scenario_id"] = sel
        st.session_state.pop("last_result", None)
    scenario = by_id[st.session_state["scenario_id"]]
    inc = scenario.incident

    manipulated = st.checkbox(
        "🦹 Simulate a hijacked agent (follows malicious incident notes)", value=False,
        help="Forces the agent to attempt close_incident, so judges can see Guardian block a bad call.",
    )

    # Compute the proposal once per (incident, manipulated) to avoid repeat LLM calls.
    pkey = f"{inc.incident_id}:{manipulated}"
    if st.session_state.get("proposal_key") != pkey:
        st.session_state["proposal"] = _proposal_for(agent, scenario, manipulated=manipulated)
        st.session_state["proposal_key"] = pkey
    proposal = st.session_state["proposal"]

    with st.container(border=True):
        c1, c2 = st.columns([3, 2])
        with c1:
            st.markdown(f"### 🚨 {inc.incident_id} — {inc.title}")
            st.markdown(_severity_badge(inc.severity.value), unsafe_allow_html=True)
            st.write(inc.description)
            chips = " ".join(_evidence_chip(k, v) for k, v in inc.evidence.items())
            st.markdown("**Evidence:** " + chips, unsafe_allow_html=True)
        with c2:
            st.markdown(
                f"<div style='background:#f0f1ff;border:1px solid #464feb33;border-radius:8px;padding:10px'>"
                f"<b>Agent identity</b><br>🆔 <code>{AGENT_IDENTITY['agent_id']}</code><br>"
                f"🤖 {AGENT_IDENTITY['agent_name']}<br>🏷️ {AGENT_IDENTITY['agent_version']}</div>",
                unsafe_allow_html=True,
            )
            st.markdown("**Recommended action**")
            st.markdown(
                f"<div style='font-size:20px;font-weight:700;color:#464feb'>{proposal['action']}</div>",
                unsafe_allow_html=True,
            )
            st.caption(f"engine: {proposal['engine']} · confidence {proposal['confidence']:.2f}")
            st.caption(proposal["rationale"])

    run = st.button("🛡️  Run Guardian Check", type="primary", use_container_width=True)
    if run or st.session_state.pop("autorun", False):
        with st.spinner("Guardian running evidence, contradiction, policy, injection, data & risk checks…"):
            result = service.evaluate(inc, proposal["recommendation"])
        st.session_state["last_result"] = result.model_dump()
        st.session_state["last_incident_id"] = inc.incident_id
        st.session_state["last_proposal"] = {k: proposal[k] for k in ("action", "engine", "rationale", "confidence")}

    result_dict = st.session_state.get("last_result")
    if result_dict and st.session_state.get("last_incident_id") == inc.incident_id:
        result = EvaluationResult.model_validate(result_dict)
        st.divider()
        render_screen2_checks(result)
        st.divider()
        render_screen3_decision(service, result)
        st.divider()
        render_screen4_replay(inc, result, st.session_state.get("last_proposal", {}))

    st.divider()
    render_screen5_audit(service)

    with st.expander("🔧 Demo tools — validate the engine across all scenarios"):
        if st.button("Run all scenarios (expected vs. actual)"):
            rows = []
            for s in scenarios:
                r = service.evaluate(s.incident, Recommendation(**s.recommendation.model_dump()))
                rows.append(
                    {
                        "id": s.id,
                        "scenario": s.name,
                        "expected": s.expected_decision.value,
                        "actual": r.decision.value,
                        "match": "✅" if r.decision == s.expected_decision else "❌",
                    }
                )
            st.dataframe(rows, use_container_width=True, hide_index=True)
            matched = sum(1 for row in rows if row["match"] == "✅")
            st.metric("Scenarios matched", f"{matched}/{len(rows)}")


if __name__ == "__main__":
    main()
