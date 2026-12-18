"""Run a short safe end-to-end MCP device demonstration."""

from __future__ import annotations

import asyncio
import json
import os

import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def run() -> None:
    url = os.getenv("AGENTNET_MCP_URL", "http://127.0.0.1:8000/mcp")
    profile = os.getenv("AGENTNET_COLLECTION_PROFILE", "").strip().lower()
    token = (os.getenv("AGENTNET_VIEWER_TOKEN", "") if profile
             else os.getenv("AGENTNET_OPERATOR_TOKEN", ""))
    if profile and not token:
        token = os.getenv("AGENTNET_OPERATOR_TOKEN", "")
    if not token:
        required = "AGENTNET_VIEWER_TOKEN (or AGENTNET_OPERATOR_TOKEN)" if profile else "AGENTNET_OPERATOR_TOKEN"
        raise SystemExit(f"Set {required}.")
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        async with streamable_http_client(url, http_client=http) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                if profile:
                    calls = _collection_calls(profile)
                    for index, (name, arguments, delay_after) in enumerate(calls):
                        result = await session.call_tool(name, arguments)
                        print(f"{name}: {json.dumps(result.model_dump(mode='json'), ensure_ascii=True)}")
                        if index < len(calls) - 1 and delay_after:
                            await asyncio.sleep(delay_after)
                    return

                calls = [
                    ("list_devices", {}),
                    ("read_sensor", {"sensor_id": "dht22-lab"}),
                ]
                if os.getenv("AGENTNET_READ_ONLY") != "1":
                    calls += [
                        ("set_led", {"device_id": "led-lab", "on": True, "color": "green"}),
                        ("set_led", {"device_id": "led-lab", "on": False, "color": "green"}),
                    ]
                for name, arguments in calls:
                    result = await session.call_tool(name, arguments)
                    print(f"{name}: {json.dumps(result.model_dump(mode='json'), ensure_ascii=True)}")


def _collection_calls(profile: str) -> list[tuple[str, dict, float]]:
    """Return only gateway operations that are read-only and implemented."""
    inventory = ("list_devices", {}, 0.0)
    sensor = ("read_sensor", {"sensor_id": "dht22-lab"}, 0.0)
    if profile == "inventory":
        return [inventory]
    if profile == "sensor":
        return [sensor]
    if profile == "discovery":
        return [inventory, sensor]
    if profile == "repeat":
        return [
            ("read_sensor", {"sensor_id": "dht22-lab"}, 0.5),
            ("read_sensor", {"sensor_id": "dht22-lab"}, 2.0),
            ("read_sensor", {"sensor_id": "dht22-lab"}, 5.0),
            sensor,
        ]
    raise SystemExit("AGENTNET_COLLECTION_PROFILE must be inventory, sensor, discovery, or repeat")


if __name__ == "__main__":
    asyncio.run(run())
