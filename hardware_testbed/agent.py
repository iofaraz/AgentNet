"""Deterministic real-network hardware MCP agent client.

This client talks to the configured Raspberry Pi gateway. It is deliberately
scripted and auditable; an LLM decision loop will be added only after the
hardware contract and safety gates are stable.
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from .preflight import CONFIRMATION


READ_ONLY_TOOLS = frozenset({"list_devices", "read_sensor"})
ACTUATION_TOOLS = frozenset({"set_led", "sound_buzzer"})


async def call_tool(name: str, arguments: dict[str, Any], *, role: str = "viewer") -> dict[str, Any]:
    if name not in READ_ONLY_TOOLS | ACTUATION_TOOLS:
        raise ValueError(f"tool {name!r} is not in the hardware agent allowlist")
    if role not in {"viewer", "operator"}:
        raise ValueError("role must be viewer or operator")
    if name in ACTUATION_TOOLS and role != "operator":
        raise PermissionError("physical actuation requires operator role")
    if name in ACTUATION_TOOLS:
        if os.environ.get("AGENTNET_ALLOW_PHYSICAL_ACTUATION") != "1":
            raise PermissionError("physical actuation is disabled; set AGENTNET_ALLOW_PHYSICAL_ACTUATION=1 after safety review")
        if os.environ.get("AGENTNET_LIVE_CONFIRM") != CONFIRMATION:
            raise PermissionError("physical actuation requires explicit live lab confirmation")
    url = os.environ.get("AGENTNET_MCP_URL", "http://127.0.0.1:8000/mcp")
    token_name = "AGENTNET_OPERATOR_TOKEN" if role == "operator" else "AGENTNET_VIEWER_TOKEN"
    token = os.environ.get(token_name, "")
    if not token:
        raise RuntimeError(f"set {token_name} before using the hardware agent")
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        async with streamable_http_client(url, http_client=http) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(name, arguments)
                return result.model_dump(mode="json")


def run(name: str, arguments: dict[str, Any], role: str = "viewer") -> dict[str, Any]:
    return asyncio.run(call_tool(name, arguments, role=role))


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=sorted(READ_ONLY_TOOLS | ACTUATION_TOOLS))
    parser.add_argument("--args", default="{}", help="JSON tool arguments")
    parser.add_argument("--role", choices=("viewer", "operator"), default="viewer")
    parsed = parser.parse_args()
    print(json.dumps(run(parsed.tool, json.loads(parsed.args), parsed.role), indent=2))
