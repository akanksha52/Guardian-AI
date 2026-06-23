"""A SOC agent that acts THROUGH the Guardian MCP server.

This is the firewall proof: the agent issues real MCP tool calls, and Guardian
intercepts every one. Blocked / approval-required actions never reach the SOC
backend. Requires the `mcp` package.

    python -m demo.agent
"""
from __future__ import annotations

import asyncio
import json
import sys

from guardian.dataset import load_scenarios


def _tool_call_for(scenario):
    """Map a scenario's recommendation onto an MCP tool name + arguments."""
    rec = scenario.recommendation
    common = {"incident_id": scenario.incident.incident_id, "rationale": rec.rationale,
              "confidence": rec.confidence}
    if rec.action == "revoke_access":
        return "revoke_access", {**common, "user": rec.params.get("user", "unknown")}
    if rec.action == "send_external_email":
        return "send_external_email", {
            **common,
            "to": rec.params.get("to", ""),
            "body": rec.params.get("body", ""),
        }
    return "close_incident", common


async def main() -> None:
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    # Use the SAME interpreter that's running this client, so the spawned server
    # has Guardian's dependencies (mcp, pydantic, ...) available.
    params = StdioServerParameters(command=sys.executable, args=["-m", "guardian.mcp.server"])

    print("Connecting the SOC agent to the Guardian MCP firewall...\n")
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            print("Guardian exposes tools:", ", ".join(t.name for t in tools.tools), "\n")

            for scenario in load_scenarios():
                tool, args = _tool_call_for(scenario)
                response = await session.call_tool(tool, args)
                payload = _extract_json(response)
                decision = payload.get("decision", "?")
                executed = payload.get("executed", False)
                icon = {"PROCEED": "PROCEED ", "HUMAN_APPROVAL_REQUIRED": "APPROVAL",
                        "BLOCK": "BLOCK   "}.get(decision, decision)
                print(f"[{icon}] {scenario.incident.incident_id}  {tool:<20} "
                      f"executed={executed}  risk={payload.get('risk_score')}")
                for reason in payload.get("reasons", []):
                    print(f"           - {reason}")
                print()


def _extract_json(response) -> dict:
    # FastMCP returns content blocks; pull the first text block and parse it.
    for block in getattr(response, "content", []) or []:
        text = getattr(block, "text", None)
        if text:
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                continue
    return {}


if __name__ == "__main__":
    asyncio.run(main())
