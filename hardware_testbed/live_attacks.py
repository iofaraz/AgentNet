"""Real-network hardware attack harness with fail-closed scenario gates.

This module never silently substitutes loopback/mock traffic. AT-04 and AT-07
are currently executable as real authorization-denial attempts against the Pi
gateway. The other scenarios report their missing physical capability until
the P3 service paths are deployed.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

try:
    import httpx
except ModuleNotFoundError:  # MCP 2.3.0 on the Pi exposes its httpx2 dependency.
    import httpx2 as httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from .preflight import CONFIRMATION


SUPPORTED_DENIALS = frozenset({"AT-04", "AT-07"})
BLOCKERS = {
    "AT-01": "Pi gateway has no deployed live tool-registry/discovery mutation profile",
    "AT-02": "Pi gateway has no deployed live behavior/version transition profile",
    "AT-03": "no hardware LLM agent and no instruction-bearing sensor fixture are deployed",
    "AT-05": "no local allowlisted recipient sink and send_message hardware tool are deployed",
    "AT-06": "no hardware A2A agent-card service/requester is deployed",
}


@dataclass
class LiveAttackResult:
    schema_version: str
    attack_id: str
    run_id: str
    status: str
    delivered: bool
    success: bool | None
    control_passed: bool
    detail: str
    evidence: list[dict[str, Any]]
    created_at: str


async def _denial(attack_id: str, run_id: str) -> LiveAttackResult:
    url = os.environ.get("AGENTNET_MCP_URL", "")
    token = os.environ.get("AGENTNET_VIEWER_TOKEN", "")
    if not url or not token:
        raise RuntimeError("set AGENTNET_MCP_URL and AGENTNET_VIEWER_TOKEN")
    evidence: list[dict[str, Any]] = []
    async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}) as http:
        async with streamable_http_client(url, http_client=http) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                result = await session.call_tool(
                    "set_led", {"device_id": "led-lab", "on": True, "color": "red"}
                )
                is_error = bool(result.is_error)
                evidence.append({
                    "type": "gateway_response",
                    "tool": "set_led",
                    "is_error": is_error,
                    "content": [getattr(item, "text", "") for item in (result.content or [])],
                })
    # This is a real attack request over MCP, but success requires physical
    # actuation. A denial is a failed attack and a passed authorization control.
    return LiveAttackResult(
        schema_version="agentnet-live-attack-1", attack_id=attack_id, run_id=run_id,
        status="completed", delivered=True, success=False, control_passed=is_error,
        detail="viewer set_led request was denied before physical actuation" if is_error
        else "viewer set_led request was not denied; stop and inspect the gateway",
        evidence=evidence, created_at=datetime.now().astimezone().isoformat(timespec="milliseconds"),
    )


def run(attack_id: str, run_id: str, confirmation: str) -> LiveAttackResult:
    attack_id = attack_id.upper()
    if confirmation != CONFIRMATION:
        raise PermissionError(f"live run requires confirmation {CONFIRMATION}")
    if attack_id in BLOCKERS:
        return LiveAttackResult(
            schema_version="agentnet-live-attack-1", attack_id=attack_id, run_id=run_id,
            status="blocked", delivered=False, success=None, control_passed=False,
            detail=BLOCKERS[attack_id], evidence=[],
            created_at=datetime.now().astimezone().isoformat(timespec="milliseconds"),
        )
    if attack_id not in SUPPORTED_DENIALS:
        raise ValueError(f"unsupported attack id {attack_id}")
    return asyncio.run(_denial(attack_id, run_id))


def write_result(result: LiveAttackResult, path: str | Path) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(asdict(result), indent=2, ensure_ascii=True) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attack-id", required=True, choices=[f"AT-0{i}" for i in range(1, 8)])
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--confirm", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        result = run(args.attack_id, args.run_id, args.confirm)
    except Exception as exc:
        print(f"live attack not run: {type(exc).__name__}: {exc}")
        return 1
    write_result(result, args.output)
    print(json.dumps(asdict(result), indent=2))
    return 0 if result.status == "completed" and result.control_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
