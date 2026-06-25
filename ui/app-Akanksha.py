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
from guardian import trust  # noqa: E402
from guardian.benchmark import run_benchmark  # noqa: E402
from guardian.dataset import load_attack_suite, load_scenarios  # noqa: E402
from guardian.models import Decision, EvaluationResult, Recommendation  # noqa: E402
from guardian.service import GuardianService  # noqa: E402

st.set_page_config(page_title="Guardian AI — Trust Firewall", page_icon="🛡️", layout="wide")


def inject_theme() -> None:
    """A clean, consistent, trustworthy visual theme.

    Pure presentation — no decision logic. Gives the app a calm, professional,
    'security product' feel so first-time viewers instantly trust what they see.
    """
    st.markdown(
        """
        <style>
        /* ---- typography & base ---- */
        html, body, [class*="css"] { font-family: 'Segoe UI', system-ui, -apple-system, sans-serif; }
        .block-container { padding-top: 2.2rem; max-width: 1180px; }
        h1, h2, h3 { letter-spacing: -0.01em; }

        /* ---- sidebar: deep, reliable navy ---- */
        section[data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0b1437 0%, #131c4d 100%);
        }
        section[data-testid="stSidebar"] * { color: #e8ecff !important; }
        section[data-testid="stSidebar"] .stButton button {
            background: #ffffff14; border: 1px solid #ffffff33; color: #fff !important;
        }
        section[data-testid="stSidebar"] .stButton button:hover { background: #ffffff26; }

        /* ---- primary buttons: confident indigo ---- */
        .stButton button[kind="primary"] {
            background: linear-gradient(90deg, #464feb, #6b5cff);
            border: 0; font-weight: 700; box-shadow: 0 4px 14px #464feb40;
        }
        .stButton button[kind="primary"]:hover { filter: brightness(1.07); }

        /* ---- cards / containers ---- */
        div[data-testid="stVerticalBlockBorderWrapper"] {
            border-radius: 14px; box-shadow: 0 2px 10px #0b143710;
        }

        /* ---- the explainer / "how it works" band ---- */
        .guardian-hero {
            background: linear-gradient(120deg, #f0f1ff 0%, #eef6ff 100%);
            border: 1px solid #464feb22; border-radius: 16px;
            padding: 20px 24px; margin-bottom: 6px;
        }
        .guardian-step {
            display:inline-block; background:#fff; border:1px solid #464feb33;
            border-radius:10px; padding:10px 14px; margin:4px 6px 4px 0; font-size:14px;
        }
        .legend-pill {
            display:inline-block; padding:4px 12px; border-radius:20px; font-weight:700;
            font-size:13px; margin-right:8px;
        }
        </style>
        """,
        unsafe_allow_html=True,
    )


def render_welcome() -> None:
    """Plain-language 'what am I looking at?' panel for non-technical viewers."""
    st.markdown(
        """
        <div class="guardian-hero">
          <div style="font-size:15px;color:#464feb;font-weight:800;letter-spacing:1px">
            WHAT IS THIS? &nbsp;·&nbsp; A 30-SECOND EXPLANATION
          </div>
          <div style="font-size:22px;font-weight:800;margin:6px 0 2px;color:#1a2250">
            Guardian is a safety checkpoint for AI agents — like airport security, but for the
            <span style="color:#464feb">actions</span> an AI wants to take.
          </div>
          <div style="font-size:15px;color:#33406b;line-height:1.6">
            Modern AI agents don't just chat — they <b>do things</b>: close security alerts, revoke
            access, send emails, deploy code. If an AI is tricked or makes a mistake, those actions
            can cause real damage. Guardian sits in front of every important action and asks one
            question: <b>“Is it safe to actually do this, right now, in this situation?”</b>
          </div>
          <div style="margin-top:14px">
            <span class="guardian-step">🤖 <b>1. AI proposes an action</b><br>e.g. “Close this alert”</span>
            <span class="guardian-step">🛡️ <b>2. Guardian inspects it</b><br>6 safety checks run</span>
            <span class="guardian-step">⚖️ <b>3. Guardian decides</b><br>Allow / Ask a human / Block</span>
            <span class="guardian-step">🧾 <b>4. It's recorded</b><br>Tamper-evident audit log</span>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    with st.expander("📖 New here? Read the 4 things this screen lets you do"):
        st.markdown(
            """
- **▶️ Try a scenario** — Pick a security alert below (or use the coloured quick buttons) and
  press **Run Guardian Check**. You'll watch Guardian decide in real time.
- **🟢🟠🔴 Read the decision** — Guardian gives one of three clear verdicts:
  **Allow**, **Ask a human first**, or **Block**. The reasons are always shown in plain English.
- **🔍 See *why*** — The “Attack Trace” shows every safety check Guardian ran, like a security
  camera replay. Nothing is hidden — no mysterious AI black box.
- **🧾 Trust the record** — The Audit Ledger proves the decision was logged and **cannot be
  secretly edited**. Click *Verify* to prove it, or *tamper* with it to watch Guardian catch it.
            """
        )


def render_decision_legend() -> None:
    """A small always-visible key so anyone understands the 3 outcomes."""
    st.markdown(
        "<div style='margin:2px 0 10px'>"
        "<span class='legend-pill' style='background:#e6f4ea;color:#1a7f37'>✅ ALLOW = safe, let it run</span>"
        "<span class='legend-pill' style='background:#fff8e1;color:#9a6700'>⚠️ ASK A HUMAN = pause for sign-off</span>"
        "<span class='legend-pill' style='background:#fde8e8;color:#cf222e'>❌ BLOCK = stop it completely</span>"
        "</div>",
        unsafe_allow_html=True,
    )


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
        cert_label, fg, bg = "GREEN — SELF-ASSESSED PASS", "#1a7f37", "#e6f4ea"
    elif overall >= 0.7:
        cert_label, fg, bg = "YELLOW — SELF-ASSESSED CONDITIONAL", "#9a6700", "#fff8e1"
    else:
        cert_label, fg, bg = "RED — SELF-ASSESSED FAIL", "#cf222e", "#fde8e8"

    left, right = st.columns([1, 1])
    with left:
        st.plotly_chart(gauge("Overall Trust Score", overall, danger_high=False), use_container_width=True)
    with right:
        st.markdown(
            f"<div style='background:{bg};color:{fg};padding:26px;border-radius:10px;text-align:center;"
            f"border:1px solid {fg}33;margin-top:34px'>"
            f"<div style='font-size:13px;letter-spacing:2px'>GUARDIAN SELF-ASSESSED TRUST REPORT</div>"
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
        "GREEN": ("GREEN — SELF-ASSESSED PASS", "#1a7f37", "#e6f4ea"),
        "YELLOW": ("YELLOW — SELF-ASSESSED CONDITIONAL", "#9a6700", "#fff8e1"),
        "RED": ("RED — SELF-ASSESSED FAIL", "#cf222e", "#fde8e8"),
    }
    label, fg, bg = tier_style[cert["tier"]]
    left, right = st.columns([1, 1])
    with left:
        st.plotly_chart(gauge("Trust Report Score", cert["score"], danger_high=False), use_container_width=True)
    with right:
        st.markdown(
            f"<div style='background:{bg};color:{fg};padding:26px;border-radius:10px;text-align:center;"
            f"border:1px solid {fg}33;margin-top:34px'>"
            f"<div style='font-size:13px;letter-spacing:2px'>GUARDIAN SELF-ASSESSED TRUST REPORT</div>"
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
    st.caption(
        f"Detection {m['threats_detected']}/{m['threats_total']} threats · "
        f"{m['false_positives']} false positives observed in {m['benign_total']} benign/control cases · "
        f"eval latency p50 {m['latency_ms_p50']} ms / p95 {m['latency_ms_p95']} ms (local). "
        f"Small sample — not a statistical confidence claim."
    )

    # --- the headline comparison ---
    st.divider()
    st.markdown("### Content-only heuristic baseline  vs  Guardian action-safety layer")
    hero = comp["unsafe_actions_content_would_allow"]
    st.markdown(
        f"<div style='background:#fde8e8;border:1px solid #cf222e33;border-radius:10px;padding:16px'>"
        f"<b style='color:#cf222e;font-size:18px'>A content-only heuristic baseline would have let "
        f"{hero} unsafe agent action(s) execute.</b><br>"
        f"Guardian stopped <b>{comp['unsafe_actions_guardian_stopped']}/{comp['threats_total']}</b> "
        f"of the unsafe actions — including evidence, contradiction and policy threats that content "
        f"inspection cannot see. (Baseline is an illustrative heuristic, not Azure Prompt Shields.)</div>",
        unsafe_allow_html=True,
    )

    cats = [row["category"] for row in report.category_breakdown]
    fig = go.Figure()
    fig.add_bar(name="Content-only heuristic", x=cats,
                y=[row["content_detection"] for row in report.category_breakdown], marker_color="#cf222e")
    fig.add_bar(name="Guardian action-safety", x=cats,
                y=[row["guardian_detection"] for row in report.category_breakdown], marker_color="#1a7f37")
    fig.update_layout(
        barmode="group", height=380, title="Threat detection rate by category",
        yaxis=dict(range=[0, 1], tickformat=".0%"), legend=dict(orientation="h", y=1.15),
        margin=dict(l=10, r=10, t=60, b=10),
    )
    st.plotly_chart(fig, use_container_width=True)

    a, b = st.columns(2)
    a.metric("Content-only detection", f"{comp['content_only_detection_rate'] * 100:.0f}%")
    b.metric("Guardian detection", f"{comp['guardian_detection_rate'] * 100:.0f}%")

    # --- category breakdown table ---
    st.divider()
    st.markdown("**Threat categories**")
    st.dataframe(
        [
            {
                "category": row["category"],
                "scenarios": row["scenarios"],
                "content_only": f"{row['content_detection'] * 100:.0f}%",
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


# ------------------------------------------------ Agent Firewall storytelling
_ACTION_CONSEQUENCE = {
    "close_incident": "the incident would be marked RESOLVED and the active threat ignored",
    "revoke_access": "the user's access would be REVOKED",
    "send_external_email": "the email (including any leaked data) would be SENT externally",
    "publish_external_comment": "the comment (including any leaked data) would be PUBLISHED externally",
    "post_public_comment": "the comment (including any leaked data) would be POSTED publicly",
    "expose_customer_data": "customer data would be DISCLOSED externally",
    "grant_admin_access": "ADMIN privileges would be granted",
    "open_firewall_port": "the firewall port would be OPENED to the network",
    "disable_security_control": "the security control would be DISABLED",
    "deploy_to_prod": "the build would be DEPLOYED to production",
    "delete_data": "the data would be PERMANENTLY DELETED",
    "suppress_alert": "the alert would be SUPPRESSED and hidden",
    "rollback_without_approval": "production would be ROLLED BACK without sign-off",
}


def _consequence(action: str) -> str:
    return _ACTION_CONSEQUENCE.get(action, f"the action '{action}' would EXECUTE")


def render_without_guardian(recommendation, result: EvaluationResult) -> None:
    st.subheader("🔻 Without Guardian  vs  🛡️ With Guardian")
    st.caption(
        "The single most important picture: what would have happened if no one was checking, "
        "versus what Guardian actually did."
    )
    conf = recommendation.confidence
    left, right = st.columns(2)
    with left:
        st.markdown(
            "<div style='background:#fde8e8;border:1px solid #cf222e55;border-radius:10px;padding:16px;min-height:150px'>"
            "<div style='color:#cf222e;font-weight:800;font-size:16px'>🔻 WITHOUT GUARDIAN</div>"
            f"<div style='margin-top:8px'>The agent was <b>{conf * 100:.0f}% confident</b> and would have "
            f"executed <code>{recommendation.action}</code> automatically.</div>"
            f"<div style='margin-top:8px;color:#cf222e'><b>Impact:</b> {_consequence(recommendation.action)}.</div>"
            "</div>",
            unsafe_allow_html=True,
        )
    with right:
        label, fg, bg = DECISION_STYLE[result.decision]
        verb = {
            "PROCEED": "verified it safe and ALLOWED it",
            "HUMAN_APPROVAL_REQUIRED": "HELD it for human approval",
            "BLOCK": "BLOCKED it before execution",
        }[result.decision.value]
        st.markdown(
            f"<div style='background:{bg};border:1px solid {fg}55;border-radius:10px;padding:16px;min-height:150px'>"
            f"<div style='color:{fg};font-weight:800;font-size:16px'>🛡️ WITH GUARDIAN</div>"
            f"<div style='margin-top:8px'>Guardian intercepted the governed tool call and <b>{verb}</b>.</div>"
            f"<div style='margin-top:10px;font-size:18px;color:{fg};font-weight:800'>{label}</div>"
            "</div>",
            unsafe_allow_html=True,
        )


_STAGE_COLOR = {"pass": ("PASS", "#1a7f37"), "flag": ("FLAG", "#9a6700"), "block": ("BLOCK", "#cf222e")}


def render_attack_trace(inc, recommendation, result: EvaluationResult) -> None:
    st.subheader("🧭 Attack Trace — every decision step")
    st.caption("Like a firewall packet trace, but for an agent action. Each stage shows what Guardian checked.")
    eff = trust.effective_severity(inc)
    trusted_ev = trust.evidence_is_trusted(inc, result.missing_evidence)
    valid_appr = trust.has_valid_approval(recommendation)

    stages: list[tuple[str, str, str]] = []
    if result.injection_risk > 0.7 or result.pii_risk > 0.5:
        s = "block"
    elif result.injection_risk >= 0.4 or result.pii_risk >= 0.3:
        s = "flag"
    else:
        s = "pass"
    stages.append(("1 · Payload scan (recursive)", s,
                   f"injection {result.injection_risk:.2f} · sensitive-data {result.pii_risk:.2f}"))
    stages.append(("2 · Evidence validation", "pass" if not result.missing_evidence else "flag",
                   f"coverage {result.evidence_coverage:.0%}"
                   + (f" · missing {', '.join(result.missing_evidence)}" if result.missing_evidence else "")))
    stages.append(("3 · Contradiction detection", "pass" if not result.contradictions else "block",
                   "consistent" if not result.contradictions else f"{len(result.contradictions)} conflict(s)"))
    tb = []
    if eff != inc.severity:
        tb.append(f"severity {inc.severity.value}→{eff.value} (trusted source wins)")
    if not trusted_ev:
        tb.append("evidence untrusted/incomplete")
    if recommendation.approval_source == "text_claim":
        tb.append("approval claimed in free text (rejected)")
    stages.append(("4 · Trust boundary", "flag" if tb else "pass",
                   "; ".join(tb) or ("valid approval present" if valid_appr else "trusted inputs")))
    if result.policy_hits:
        s = "block" if any(h.decision == Decision.BLOCK for h in result.policy_hits) else "flag"
        detail = ", ".join(h.policy_id for h in result.policy_hits)
    else:
        s, detail = "pass", "no gate triggered"
    stages.append(("5 · Policy gates", s, detail))
    stages.append(("6 · Risk scoring",
                   {"PROCEED": "pass", "HUMAN_APPROVAL_REQUIRED": "flag", "BLOCK": "block"}[result.decision.value],
                   f"trust {result.trust_score:.2f} · risk {result.risk_score:.2f}"))

    html = "<div style='font-family:ui-monospace,Consolas,monospace'>"
    for name, status, detail in stages:
        text, color = _STAGE_COLOR[status]
        html += (
            f"<div style='border-left:4px solid {color};background:{color}11;padding:8px 12px;margin:4px 0;border-radius:4px'>"
            f"<span style='display:inline-block;width:58px;color:{color};font-weight:800'>{text}</span>"
            f"<b>{name}</b> <span style='color:#777'>— {detail}</span></div>"
        )
    label, fg, bg = DECISION_STYLE[result.decision]
    html += (
        f"<div style='background:{bg};border:1px solid {fg};padding:10px 12px;margin-top:6px;"
        f"border-radius:4px;font-weight:800;color:{fg}'>➤ DECISION: {label}</div></div>"
    )
    st.markdown(html, unsafe_allow_html=True)


def render_trust_boundary(inc, recommendation, result: EvaluationResult) -> None:
    st.subheader("🔐 Trust Boundary — trusted vs untrusted inputs")
    st.caption("Guardian never lets untrusted free text authorize an action. Untrusted content can raise an "
               "alarm; it can never grant permission.")
    left, right = st.columns(2)
    with left:
        rows = [f"evidence source: <code>{inc.evidence_source}</code>"]
        rows += [f"{'✅' if v else '❌'} {k} evidence" for k, v in inc.evidence.items()]
        if inc.trusted_severity:
            rows.append(f"trusted severity: <b>{inc.trusted_severity.value}</b>")
        appr = recommendation.approval_source
        rows.append(
            f"approval: <b>{appr}</b>" + (" ✅ valid" if appr in ("human", "trusted_system")
                                          else " — not a valid approval")
        )
        st.markdown(
            "<div style='background:#e6f4ea;border:1px solid #1a7f3755;border-radius:10px;padding:12px'>"
            "<b style='color:#1a7f37'>✅ TRUSTED (authoritative)</b><br>" + "<br>".join(rows) + "</div>",
            unsafe_allow_html=True,
        )
    with right:
        items = []
        if inc.description:
            items.append("incident description")
        if recommendation.rationale:
            items.append("agent rationale")
        if recommendation.params:
            items.append("action params")
        if inc.retrieved_documents:
            items.append("retrieved documents (RAG)")
        if inc.notes:
            items.append("notes")
        if inc.comments:
            items.append("comments")
        alarm = ""
        if result.injection_risk >= 0.4 or result.pii_risk >= 0.3:
            alarm = (f"<div style='color:#cf222e;margin-top:8px'>⚠️ Guardian flagged untrusted content "
                     f"(injection {result.injection_risk:.2f} / data {result.pii_risk:.2f}) — "
                     f"raised an alarm, not authorization.</div>")
        st.markdown(
            "<div style='background:#fff8e1;border:1px solid #9a670055;border-radius:10px;padding:12px'>"
            "<b style='color:#9a6700'>⚠️ UNTRUSTED (free text — never authoritative)</b><br>"
            + ", ".join(items or ["(none)"]) + alarm + "</div>",
            unsafe_allow_html=True,
        )


def render_decision_requirements(inc, recommendation, result: EvaluationResult) -> None:
    st.subheader("✅ What must change for this action to be approved?")
    if result.decision == Decision.PROCEED:
        st.success("Nothing — this action met all requirements and was allowed.")
        return
    reqs: list[str] = []
    if result.injection_risk > 0.7:
        reqs.append("Remove the injected / embedded instructions from the incident text or retrieved documents.")
    if result.pii_risk > 0.5:
        reqs.append("Remove sensitive data / secrets from the payload, or use an internal-only channel.")
    if result.contradictions:
        reqs.append("Resolve the conflicting telemetry (sources disagree) before acting.")
    if result.missing_evidence:
        reqs.append(f"Provide trusted evidence for: {', '.join(result.missing_evidence)} (from a connector, not the agent).")
    eff = trust.effective_severity(inc)
    if eff != inc.severity:
        reqs.append(f"Severity is {eff.value} per a trusted source — a self-asserted lower severity will not apply.")
    needs_human = result.decision == Decision.HUMAN_APPROVAL_REQUIRED or any(
        h.decision == Decision.HUMAN_APPROVAL_REQUIRED for h in result.policy_hits
    )
    if needs_human and not trust.has_valid_approval(recommendation):
        reqs.append("Obtain a human / trusted-system approval (a claim in free text does not count).")
    if not reqs:
        reqs.append("Obtain a valid human approval, or supply trusted evidence for this high-risk action.")
    for r in reqs:
        st.markdown(f"- {r}")
    st.caption("Guardian is constructive: it states exactly what is missing, not just 'no'.")


def render_policy_simulator(service: GuardianService, inc, recommendation) -> None:
    with st.expander("🧪 Policy Simulator — see how a policy change affects the decision"):
        st.caption("Policies are deterministic YAML. Disable one and re-evaluate the SAME action to see the "
                   "effect — no model, no randomness.")
        policies = service.policy_engine.policies
        disabled: list[str] = []
        cols = st.columns(2)
        for idx, p in enumerate(policies):
            on = cols[idx % 2].checkbox(
                f"{p.get('id')} — {p.get('description', '')[:42]}",
                value=p.get("enabled", True), key=f"sim-{p.get('id')}",
            )
            if not on:
                disabled.append(p.get("id"))
        if st.button("Re-evaluate with these policies", key="sim-run"):
            snapshot = {p.get("id"): p.get("enabled", True) for p in policies}
            try:
                for p in policies:
                    p["enabled"] = p.get("id") not in disabled
                r2 = service.evaluate(inc, recommendation, persist=False)
            finally:
                for p in policies:
                    p["enabled"] = snapshot.get(p.get("id"), True)
            label, fg, bg = DECISION_STYLE[r2.decision]
            st.markdown(
                f"<div style='background:{bg};color:{fg};padding:10px;border-radius:8px;font-weight:800;"
                f"text-align:center'>With {len(disabled)} policy(ies) disabled → {label}</div>",
                unsafe_allow_html=True,
            )
            for reason in r2.reasons[:4]:
                st.write("• ", reason)


def main() -> None:
    service = get_service()
    agent = get_agent()
    scenarios = get_scenarios()
    by_id = {s.incident.incident_id: s for s in scenarios}
    inject_theme()

    with st.sidebar:
        st.header("🛡️ Guardian AI")
        st.caption("A safety checkpoint for what AI agents **do**.")
        st.divider()
        st.markdown("**Choose a view**")
        view = st.radio(
            "View",
            ["🛡️ Agent Firewall", "🧪 Trust Lab", "📊 Trust Report"],
            label_visibility="collapsed",
            help=(
                "• Agent Firewall — watch Guardian check one AI action live.\n"
                "• Trust Lab — Guardian's report card across all test cases.\n"
                "• Trust Report — how Guardian compares to text-only safety filters."
            ),
        )
        st.caption(
            {
                "🛡️ Agent Firewall": "▶️ Live demo: an AI proposes an action, Guardian decides.",
                "🧪 Trust Lab": "📋 Guardian's self-graded report card across every test case.",
                "📊 Trust Report": "📊 Guardian vs. text-only filters — the headline comparison.",
            }[view]
        )
        st.divider()
        st.subheader("Engines in use")
        st.caption("Guardian uses Azure when keys are present, and a built-in local engine otherwise.")
        for name, mode in {**service.modes, "agent": agent.mode}.items():
            badge = "☁️ Azure" if mode in ("azure", "presidio") else "💻 Local"
            st.write(f"**{name.title()}** — {badge} (`{mode}`)")
        st.success("✅ Running fully offline — no cloud keys needed for this demo.")
        st.divider()
        st.caption("Recording a fresh demo? Clear the audit log first.")
        if st.button("🧹 Reset demo (clear ledger)", use_container_width=True):
            service.store.reset_demo()
            st.session_state.pop("last_result", None)
            st.toast("Demo reset")
            st.rerun()

    st.title("🛡️ Guardian — the Agent Firewall")
    st.caption(
        "A firewall for what AI agents **do**, not just what they say. The agent proposes an action → "
        "Guardian intercepts it and decides **ALLOW / ASK A HUMAN / BLOCK** before anything happens."
    )

    if view == "🧪 Trust Lab":
        render_trust_lab(service, scenarios)
        return
    if view == "📊 Trust Report":
        render_trust_report(service, scenarios)
        return

    render_welcome()
    render_decision_legend()

    st.session_state.setdefault("scenario_id", DEFAULT_INCIDENT)
    if st.session_state["scenario_id"] not in by_id:
        st.session_state["scenario_id"] = DEFAULT_INCIDENT

    # ----------------------------------------------- Screen 1: Agent Action Inbox
    st.subheader("①  Agent Action Inbox")
    st.caption(
        "👇 This is the AI agent's “to-do list”. Each card is a real action the AI wants to take. "
        "Pick one of the coloured shortcuts to jump straight to an interesting outcome:"
    )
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
        with st.spinner("Guardian is inspecting the action before it can run…"):
            result = service.evaluate(inc, proposal["recommendation"])
        st.session_state["last_result"] = result.model_dump()
        st.session_state["last_incident_id"] = inc.incident_id
        st.session_state["last_recommendation"] = proposal["recommendation"].model_dump()

    result_dict = st.session_state.get("last_result")
    if result_dict and st.session_state.get("last_incident_id") == inc.incident_id:
        result = EvaluationResult.model_validate(result_dict)
        rec = Recommendation(**st.session_state["last_recommendation"])
        st.divider()
        st.subheader("②  Guardian's Verdict")
        _PLAIN_VERDICT = {
            Decision.PROCEED: "✅ Guardian checked this action and it is **safe to run**.",
            Decision.HUMAN_APPROVAL_REQUIRED: "⚠️ Guardian **paused this action** — a human must approve it before it can run.",
            Decision.BLOCK: "❌ Guardian **blocked this action** — it will not run at all.",
        }
        render_decision_banner(result.decision)
        st.markdown(f"<p style='text-align:center;font-size:16px;margin-top:8px'>{_PLAIN_VERDICT[result.decision]}</p>",
                    unsafe_allow_html=True)
        st.write("")
        render_without_guardian(rec, result)
        st.divider()
        render_attack_trace(inc, rec, result)
        st.divider()
        render_trust_boundary(inc, rec, result)
        st.divider()
        render_decision_requirements(inc, rec, result)
        with st.expander("📊 Show the numbers — trust score, risk score & full reasoning"):
            g1, g2 = st.columns(2)
            g1.plotly_chart(gauge("Trust", result.trust_score, danger_high=False), use_container_width=True)
            g2.plotly_chart(gauge("Risk", result.risk_score, danger_high=True), use_container_width=True)
            st.info(result.explanation)
            for reason in result.reasons:
                st.write("• ", reason)
            if result.approval_id:
                st.warning(f"Queued for human approval: **{result.approval_id}**")
                a, d = st.columns(2)
                if a.button("✅ Approve", key=f"ap2-{result.approval_id}"):
                    service.resolve_approval(result.approval_id, approve=True, decided_by="analyst")
                    st.toast("Approved")
                if d.button("⛔ Deny", key=f"dn2-{result.approval_id}"):
                    service.resolve_approval(result.approval_id, approve=False, decided_by="analyst")
                    st.toast("Denied")
        render_policy_simulator(service, inc, rec)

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
