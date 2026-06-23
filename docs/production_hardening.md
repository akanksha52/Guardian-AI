# Guardian — Production Hardening Path

This prototype is intentionally honest about what is demo-grade. To run Guardian for real:

## Enforcement boundary (close the bypass gap)
- Deploy the Guardian MCP server as the **only** governed tool path for agents.
- Put an **API gateway / egress proxy** (e.g. Azure API Management) in front of downstream
  systems so agents cannot reach actions except through Guardian.
- Network-isolate downstream APIs (private endpoints) from the agent runtime.

## Identity (make "agent identity" real)
- Replace the self-asserted `agent_id` string with **Entra Agent ID** / a signed credential
  (JWT) and verify it per request. Record the verified identity in the audit entry.

## Audit (beyond tamper-evident)
- Keep `GUARDIAN_LEDGER_SECRET` in **Key Vault / HSM**, never in the DB.
- Periodically **anchor the head MAC** to an append-only / WORM store (or a transparency log).
- Replicate the ledger to immutable storage (e.g. immutable blob with legal hold).

## Detection (raise the floor)
- Use **Azure Prompt Shields** as the primary injection detector (already supported when
  `AZURE_CONTENT_SAFETY_*` is set); demote the local regex detector to fallback only.
- Add a semantic/LLM classifier for obfuscated and data-embedded instructions.
- Normalize unicode before scanning to defeat homoglyph/fullwidth evasion.

## Trusted evidence connectors
- Wire `evidence` and `trusted_severity` to **signed** feeds from Sentinel / Defender / Entra,
  not agent-supplied values. Mark `evidence_source` accordingly.

## Scale & latency
- Run `GuardianService` as a stateless service; replace SQLite with Postgres / an event store.
- Cache adapter clients; the deterministic engines are sub-millisecond locally — validate p95
  under real Prompt Shields / Presidio latency before quoting SLAs.

## Workflow integration
- SOC: ServiceNow / Sentinel incident actions.
- IT: Entra / Intune privileged actions.
- DevOps: change-management + CI gates for deploy/rollback/delete.
