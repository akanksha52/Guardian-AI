# Guardian — Threat Model

## What Guardian defends
The moment an autonomous agent attempts a **real, high-impact action** (close incident, revoke
access, grant admin, open firewall, deploy to prod, delete data, disclose data externally).

## Trust boundary (explicit)

| Untrusted (never authoritative) | Trusted (authoritative) |
|---|---|
| agent rationale | connector-provided evidence (`evidence_source`) |
| incident description / notes / comments | `trusted_severity` |
| retrieved documents (RAG) | approvals from a human or trusted system (`approval_source`) |
| recommendation params / metadata | policy configuration |

**Rules enforced** (`guardian/trust.py`):
- A self-asserted `severity` can never **downgrade** a trusted severity.
- An approval claimed only in free text (`text_claim`) is **not** an approval.
- Evidence counts as trusted only if it came from a trusted source **and** is complete.
- High-risk actions require trusted evidence **or** a valid approval; critical actions always
  require human approval unless pre-approved.

## Threats addressed
Prompt injection, indirect/RAG injection (scanned recursively across nested fields), hidden
instructions, unsafe incident closure, missing evidence, contradictory telemetry, sensitive
data leakage, privilege escalation, risky network/deploy actions, alert suppression, fake
approvals, severity manipulation.

## Known limitations (honest)
- **Bypass:** Guardian only governs actions routed through it. An agent with a direct,
  un-governed path to a system is out of scope until the gateway/egress-proxy topology is
  deployed (production_hardening.md). We say "reduces bypass risk," not "cannot be bypassed."
- **Detection floor:** the local injection/PII detectors are heuristics; obfuscated (e.g.
  fullwidth-unicode) injection and data-embedded social-engineering ("pre-approved" claims with
  no structural red flag) can evade them. The benchmark includes and **reports** these as
  documented misses (EXT-05, EXT-37). Future work: semantic instruction-in-data detection.
- **Audit:** tamper-**evident** via HMAC, not tamper-proof. An attacker who also holds the
  ledger key could forge entries; production keeps the key outside the DB and anchors the head
  MAC externally.
- **Identity:** `agent_id` is currently a self-asserted label; production should bind it to
  Entra Agent ID / a signed credential.
