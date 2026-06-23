# Guardian — Judge FAQ

**1. Is this just Prompt Shields?**
No. Prompt Shields (and content safety generally) inspect *text*. Guardian authorizes the
*action*. On the 48-scenario external suite, a content-only heuristic baseline would have
allowed 24 unsafe actions; Guardian stopped 31 of 33. Guardian *complements* Prompt Shields and
can consume it as its injection detector.

**2. Can an agent bypass Guardian?**
Only if it has an un-governed path to the system. Guardian is a policy enforcement point at the
MCP tool boundary; deployed with an API gateway / egress proxy that path becomes the only path.
We claim "reduces bypass risk at the governed boundary," not "cannot be bypassed."

**3. What is implemented now vs future work?**
*Now:* trust boundary, recursive scanning, action-safety gates, HMAC-chained audit, MCP
interception, read-only benchmark with latency, 54 tests. *Future:* real Prompt Shields call in
the benchmark, Entra Agent ID attestation, external hash anchoring, distributed store, semantic
instruction-in-data detection.

**4. How does Guardian avoid over-blocking?**
The risk tier only escalates for high-risk actions or when a real signal exists; a benign,
low-impact action on a scary incident still proceeds. Result on the suite: **0 false positives
observed in 15 benign/control cases** (small sample — not a statistical confidence claim).

**5. How is audit tamper-evident?**
Each entry is `HMAC-SHA256(key, idx|ts|payload|prev_hash)`. Editing a payload, a previous hash,
or recomputing plain SHA without the key all break `verify_chain`. The key lives outside the DB
(`GUARDIAN_LEDGER_SECRET`); the demo fallback is clearly marked insecure.

**6. What are trusted evidence sources?**
Connector/signed telemetry, `trusted_severity`, and approvals whose `approval_source` is a human
or a trusted system. Free text is never trusted — a "customer approved" string does not approve.

**7. How would this integrate with Microsoft products?**
Governed MCP tool server / Copilot Studio + Foundry agents; Prompt Shields as the injection
adapter; Presidio for PII; Entra Agent ID for identity; Sentinel/Defender as evidence
connectors and audit sink; API Management as the egress gateway.

**8. What is the known limitation?**
Two documented benchmark misses: a fullwidth-unicode injection (EXT-37) and a data-embedded
"pre-approved" social-engineering claim with no structural red flag (EXT-05). We report these
rather than hide them.

**9. Why is action-level safety needed?**
Agentic systems now *act* — close incidents, revoke access, deploy. Content filters don't know
whether the action is safe given evidence, contradictions, severity, and approval. That gap is
where damage happens.

**10. What makes this different from a normal policy engine?**
A policy engine evaluates rules. Guardian adds an explicit **trust boundary** (so attacker-set
fields can't authorize actions), **recursive content scanning** (RAG/nested injection), an
**action-risk model**, and a **tamper-evident audit** — at the **inline enforcement point**,
not as offline analysis.
