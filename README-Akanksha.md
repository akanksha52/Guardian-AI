# Guardian AI — The Authorization Firewall for Autonomous Agent Actions

> **Guardian is a firewall for what AI agents *do* — not just what they *say*.**
> Content-level safety (e.g. Azure Prompt Shields) checks the *text*. Guardian checks whether
> the proposed **action** is safe *in context*, then PROCEED / HUMAN-APPROVAL / BLOCK before it
> executes — with a tamper-evident audit trail.

Guardian is a **pre-execution Policy Enforcement Point (PEP)** for autonomous agents.
It **intercepts governed tool calls** at the **Model Context Protocol (MCP)** layer, so a
high-impact action (close an incident, revoke access, grant admin, deploy to prod) is evaluated
*before* it can execute. When deployed at the governed action boundary (MCP server / API
gateway / egress proxy) this is designed to **reduce bypass risk**; it is not a claim that an
agent can never route around an un-governed path (see [docs/threat_model.md](docs/threat_model.md)).

```
AI Agent ──(MCP tool call)──▶ Guardian MCP Server ──▶ [Recursive scan • Evidence •
                                     │                  Contradiction • Trust boundary •
                                     │                  Policy • Injection • PII • Risk • Audit]
                                     │
                 ┌───────────────────┼───────────────────┐
                 ▼                   ▼                   ▼
            ✅ PROCEED        ⚠️ HUMAN APPROVAL        ❌ BLOCK
          (forward to SOC)    (queue, do NOT run)   (never runs)
```

## Complements Microsoft's stack — does not replace it

Guardian does **not** replace Prompt Shields, Defender, Sentinel, Entra, Purview, or Foundry
guardrails. It **complements** them by operating at the governed **tool/action boundary** — the
moment an AI agent attempts to execute a real action. Content safety checks text; Guardian
checks whether the proposed action is safe in context.

| | Guardian |
|---|---|
| Enforcement point | **Inline at the governed MCP tool-call boundary** — not a passive advisor |
| Determinism | Hard **policy gates** + an explicit **trust boundary**; the risk score is a transparent *tier* |
| Trust boundary | Trusted (connector evidence, trusted_severity, human/trusted-system approvals) vs untrusted (free text) |
| Injection defense | Azure **Prompt Shields** when configured; local pattern detector fallback |
| PII / secrets | **Presidio** when installed; local regex fallback |
| Audit | **HMAC-chained** ledger — tamper-**evident** (not tamper-proof; key lives outside the DB) |

## Azure-first, local-always

Every external dependency has a local fallback. With Azure keys present, Guardian uses the
real services; without them, it runs fully offline. **The demo never breaks on stage.**

| Capability | Azure service | Local fallback |
|---|---|---|
| Prompt injection | Azure AI Content Safety – Prompt Shields | Pattern / heuristic detector |
| PII & secrets | Microsoft Presidio | Regex detector |
| Reasoning / explanation | Azure OpenAI | Deterministic template |
## Getting started (new contributor — start here)

**Prerequisites:** Python **3.10+** (developed on 3.14), and `git`. No cloud account or API keys are required — Guardian runs fully offline using local fallbacks.

```powershell
# 1. Get the code
git clone https://github.com/<your-username>/Guardian.git
cd Guardian

# 2. Create and activate a virtual environment (Windows PowerShell)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
#   macOS/Linux:  python3 -m venv .venv && source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Sanity-check everything works (should print 54 passed)
python -m pytest -q

# 5. Launch the app  ⚠️ use `streamlit run`, NOT `python ui/app.py`
streamlit run ui/app.py
```

The UI opens at **http://localhost:8501**. In the sidebar, pick **🛡️ Agent Firewall**, click **🧹 Reset demo**, then click a scenario button (or `INC-4821`) and press **🛡️ Run Guardian Check**.

### Run without the UI (CLI)
```powershell
python -m demo.soc_agent          # a real SOC agent proposes actions -> Guardian decides
python -m demo.external_benchmark # 48-scenario red-team benchmark + report
python -m demo.run_scenarios      # 11 built-in scenarios: expected vs actual
python -m demo.agent              # MCP firewall: the agent is intercepted at the tool-call boundary
```

### (Optional) enable Azure services
```powershell
copy .env.example .env   # fill in keys; without them, Guardian uses local fallbacks
```

### Troubleshooting
- **`streamlit` is not recognized** → you're not in the venv. Run `.\.venv\Scripts\Activate.ps1`, or use `.\.venv\Scripts\python.exe -m streamlit run ui/app.py`.
- **The app shows nothing / weird warnings when you run `python ui/app.py`** → Streamlit apps must be launched with `streamlit run ui/app.py`.
- **Audit Ledger shows "BROKEN"** → it's reading an old database. Click **🧹 Reset demo** in the sidebar (or delete `guardian.db`) and re-run.
- **Port 8501 in use** → `streamlit run ui/app.py --server.port 8502`.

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
