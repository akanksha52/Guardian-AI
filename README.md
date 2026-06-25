# Guardian AI — The Authorization Firewall for Autonomous Agent Actions

> Content safety (Prompt Shields) checks what an agent **says**.
> **Guardian checks what an agent is about to *do*** — and blocks it inline,
> deterministically, with a tamper-evident audit trail, *before* it touches your systems.

Guardian is a **pre-execution Policy Enforcement Point (PEP)** for autonomous agents.
It intercepts agent **tool calls** at the **Model Context Protocol (MCP)** layer, so an agent
*physically cannot* execute a high-impact action (close an incident, revoke access, email a
customer) without first earning the right to do so.

```
AI Agent ──(MCP tool call)──▶ Guardian MCP Server ──▶ [Evidence • Contradiction •
                                     │                  Policy • Injection • PII •
                                     │                  Risk • Decision • Audit]
                                     │
                 ┌───────────────────┼───────────────────┐
                 ▼                   ▼                   ▼
            ✅ PROCEED        ⚠️ HUMAN APPROVAL        ❌ BLOCK
          (forward to SOC)    (queue, do NOT run)   (never runs)
```

## Why this wins (and why it's different)

Microsoft already ships content-level safety (Azure AI Content Safety **Prompt Shields**),
PII detection (**Presidio**), and agent guardrails (**Foundry Agent Service**). Guardian does
**not** rebuild those — it **stands on them** and fills the genuinely missing gap:

**action-level, deterministic authorization for what an agent is allowed to *do*.**

| | Guardian |
|---|---|
| Enforcement point | **Inline at the MCP tool-call layer** — not a passive advisor |
| Determinism | Hard **policy gates** (YAML) decide; the risk score is an honest, transparent *tier* |
| Injection defense | Azure **Prompt Shields** (auto local fallback) |
| PII / secrets | **Presidio** (auto local fallback) |
| Explanations | **Azure OpenAI** (auto local template fallback) |
| Audit | **Hash-chained** ledger — tampering is *detectable*, demoable live |

## Azure-first, local-always

Every external dependency has a local fallback. With Azure keys present, Guardian uses the
real services; without them, it runs fully offline. **The demo never breaks on stage.**

| Capability | Azure service | Local fallback |
|---|---|---|
| Prompt injection | Azure AI Content Safety – Prompt Shields | Pattern / heuristic detector |
| PII & secrets | Microsoft Presidio | Regex detector |
| Reasoning / explanation | Azure OpenAI | Deterministic template |

## Quick start

```powershell
# 1. Create environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 2. (Optional) enable Azure services
copy .env.example .env   # then fill in keys; otherwise local fallback is used

# 3. Run the 10-scenario proof (no Azure needed)
python -m demo.run_scenarios

# 4. Launch the live demo UI
streamlit run ui/app.py

# 5. Run the real MCP firewall (agent is physically intercepted)
python -m demo.agent
```

## How to run the hackathon demo

**Setup (one time):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Run the CLI demo (real SOC agent → Guardian, fully local, no Azure keys):**
```powershell
python -m demo.soc_agent
```

**Run the Streamlit UI (the 5-screen judge demo):**
```powershell
streamlit run ui/app.py
```

**Expected demo flow (UI):**
1. **Agent Action Inbox** — `INC-4821` is the hero card with agent identity `SOC-AUTONOMOUS-001`
   and the agent's recommended action. Click **Run Guardian Check**.
2. **Guardian Evaluation** — six checks report: Evidence Coverage, Contradiction, Policy,
   Prompt Injection, Sensitive Data, Risk Scoring.
3. **Trust Decision** — a big badge (PROCEED / HUMAN APPROVAL / BLOCK) with trust & risk gauges
   and the top 3 reasons.
4. **Decision Replay** — a timeline of what the agent saw and why Guardian decided.
5. **Audit Ledger** — hash-chained entries (timestamp, incident, agent_id, action, decision,
   hash, prev_hash). Click **Verify chain integrity**, then use the tamper expander to prove
   edits are detected.

Use the **quick scenario buttons** to jump between outcomes: Clean → PROCEED,
INC-4821 missing evidence → HUMAN APPROVAL, Prompt injection → BLOCK, Sensitive data → BLOCK.
The **Reset demo** button (sidebar) clears the ledger for a clean recording.

## Repository layout

```
guardian-ai/
├── guardian/
│   ├── models.py            # Pydantic domain models
│   ├── config.py            # Azure/local mode detection
│   ├── service.py           # Orchestrator: evaluate()
│   ├── store.py             # SQLite persistence
│   ├── engines/             # evidence, contradiction, policy, scoring, decision
│   ├── adapters/            # injection, pii, reasoner (Azure + local)
│   ├── audit/               # hash-chained ledger
│   └── mcp/                 # MCP enforcement server + mock SOC backend
├── demo/                    # scenario runner + intercepted agent
├── ui/                      # Streamlit dashboard
├── config/policies.yaml     # deterministic policy gates
├── data/scenarios.json      # 10 synthetic SOC cases
└── tests/                   # pytest suite
```

## The 30-second demo script

1. A SOC agent recommends **"Close incident INC-4821 (High severity)"** with 0.92 confidence.
2. Guardian intercepts the MCP `close_incident` call.
3. Endpoint evidence is missing **and** policy says High severity needs approval → **BLOCK**.
4. The audit ledger shows a hash-chained entry. Click **Verify** → ✓ intact.
5. Tamper with the database → click **Verify** → ✗ tampering detected at index *N*.

> "Wow — it actually stops bad AI decisions, and proves it didn't lie about it."
