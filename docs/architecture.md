# Guardian — Architecture

**One line:** Guardian is a firewall for what AI agents *do* — not just what they *say*.

## Pipeline (per proposed action)

```
Incident + Recommendation (agent proposes an action)
  → recursive untrusted-text scan (guardian/scanning.py)
  → evidence coverage            (engines/evidence.py)
  → contradiction detection      (engines/contradiction.py)
  → prompt-injection check       (adapters/injection.py — Prompt Shields or local)
  → sensitive-data check         (adapters/pii.py — Presidio or local)
  → trust boundary               (guardian/trust.py: effective severity, trusted evidence, valid approval)
  → deterministic policy gates   (engines/policy.py + config/policies.yaml)
  → risk tier (advisory)         (engines/scoring.py)
  → most-restrictive decision    (engines/decision.py)  + valid-approval downgrade
  → HMAC-chained audit + optional approval (audit/ledger.py, store.py)
  ⇒ PROCEED / HUMAN_APPROVAL_REQUIRED / BLOCK
```

## Where decisions come from (in priority order)
1. **Hard policy gates** (YAML) — deterministic; the authority.
2. **Hard rules** — injection above threshold and sensitive-data leakage force BLOCK.
3. **Risk tier** — only *escalates* high-risk actions or cases with a real signal; never the sole authority.
4. **Valid approval** — a human / trusted-system approval satisfies approval-required gates, but can never override a BLOCK.

## Enforcement boundary
The agent acts **through** the Guardian MCP server (`guardian/mcp/server.py`). Side effects run
only on PROCEED. In production this boundary is the MCP server **plus** an API gateway / egress
proxy so the governed tool path is the only path (see production_hardening.md).

## Components
- `guardian/service.py` — orchestrator (`evaluate`)
- `guardian/trust.py` — trust boundary + high-risk action set
- `guardian/scanning.py` — recursive untrusted-text extraction
- `guardian/engines/*` — evidence, contradiction, policy, scoring, decision
- `guardian/adapters/*` — injection (Prompt Shields), PII (Presidio), reasoner (Azure OpenAI), each with local fallback
- `guardian/audit/ledger.py` — HMAC-SHA256 hash chain
- `guardian/benchmark.py` — read-only evaluation report (no new engine)
- `ui/app.py` — Streamlit (Live Demo, Trust Lab, Trust Report)
