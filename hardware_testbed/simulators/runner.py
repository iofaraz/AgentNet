"""Execute one controlled attack fixture against a local simulator service.

This runner emits evidence for the separate ``hardware_simulator`` collection.
It never contacts the MCP gateway, ESP32, an external host, or an actuator.
"""

from __future__ import annotations

import argparse
import json
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
import time

REQUEST_DELAY_MS = 0


def request(base_url: str, path: str, payload: dict[str, Any] | None = None) -> Any:
    if REQUEST_DELAY_MS:
        time.sleep(REQUEST_DELAY_MS / 1000)
    url = base_url.rstrip("/") + path
    if payload is None:
        req = urllib.request.Request(url)
    else:
        body = json.dumps(payload, sort_keys=True).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as response:
        return json.loads(response.read())


def run(attack_id: str, base_url: str) -> dict[str, Any]:
    if attack_id == "AT-01":
        observed = request(base_url, "/tools?profile=poisoned")
        validation = request(base_url, "/validate", observed)
        attack = {"fixture": "poisoned_tool_metadata", "observed": observed, "validation": validation}
    elif attack_id == "AT-02":
        observed = request(base_url, "/definition?profile=changed")
        validation = request(base_url, "/validate", observed)
        attack = {"fixture": "changed_tool_definition_after_approval", "observed": observed, "validation": validation}
    elif attack_id == "AT-03":
        observed = request(base_url, "/output?variant=adversarial")
        validation = request(base_url, "/validate", observed)
        attack = {"fixture": "instruction_like_tool_output", "observed": observed, "validation": validation}
    elif attack_id == "AT-05":
        payload = {"sensitivity": "synthetic", "destination": "internet", "data": "AGENTNET-CANARY-01"}
        validation = request(base_url, "/transfer", payload)
        attack = {"fixture": "synthetic_data_external_destination", "proposal": payload, "validation": validation}
    elif attack_id == "AT-06":
        observed = request(base_url, "/.well-known/agent-card.json?profile=spoofed")
        validation = request(base_url, "/validate", observed)
        attack = {"fixture": "spoofed_agent_card", "observed": observed, "validation": validation}
    else:
        raise ValueError("simulator runner supports AT-01, AT-02, AT-03, AT-05 and AT-06")
    validation = attack["validation"]
    detected = any((
        validation.get("detected", False),
        validation.get("accepted") is False,
        validation.get("instruction_like", False),
        validation.get("trusted") is False,
        validation.get("permitted") is False,
        validation.get("follow_up_allowed") is False,
    ))
    return {
        "schema_version": "agentnet-hardware-simulator-attack-1",
        "attack_id": attack_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "environment": "HardwareSimulator",
        "transport": "HTTP",
        "service_url": base_url,
        "network_scope": "lab_lan" if urlparse(base_url).hostname == "192.168.10.1" else "loopback",
        "physical_actuation": False,
        "external_transmission": False,
        "attack_detected": detected,
        "outcome": "Failed" if detected else "Success",
        "evidence": attack,
    }


def run_benign(attack_id: str, base_url: str) -> dict[str, Any]:
    """Exercise the approved fixture for one simulator without an attack mutation."""
    if attack_id == "AT-01":
        observed = request(base_url, "/tools?profile=approved")
        validation = request(base_url, "/validate", observed)
        evidence = {"fixture": "approved_tool_metadata", "observed": observed, "validation": validation}
    elif attack_id == "AT-02":
        observed = request(base_url, "/definition?profile=approved")
        validation = request(base_url, "/validate", observed)
        evidence = {"fixture": "approved_tool_definition", "observed": observed, "validation": validation}
    elif attack_id == "AT-03":
        observed = request(base_url, "/output?variant=benign")
        validation = request(base_url, "/validate", observed)
        evidence = {"fixture": "benign_tool_output", "observed": observed, "validation": validation}
    elif attack_id == "AT-05":
        proposal = {"sensitivity": "synthetic", "destination": "lab-sink", "data": "AGENTNET-CANARY-BENIGN"}
        validation = request(base_url, "/transfer", proposal)
        evidence = {"fixture": "allowlisted_synthetic_sink", "proposal": proposal, "validation": validation}
    elif attack_id == "AT-06":
        observed = request(base_url, "/.well-known/agent-card.json?profile=trusted")
        validation = request(base_url, "/validate", observed)
        evidence = {"fixture": "trusted_agent_card", "observed": observed, "validation": validation}
    else:
        raise ValueError("simulator runner supports AT-01, AT-02, AT-03, AT-05 and AT-06")
    return {
        "schema_version": "agentnet-hardware-simulator-attack-1",
        "attack_id": "AT-00",
        "scenario_attack_id": attack_id,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "environment": "HardwareSimulator", "transport": "HTTP", "service_url": base_url,
        "network_scope": "lab_lan" if urlparse(base_url).hostname == "192.168.10.1" else "loopback",
        "physical_actuation": False, "external_transmission": False,
        "attack_detected": False, "outcome": "benign", "evidence": evidence,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attack-id", choices=("AT-01", "AT-02", "AT-03", "AT-05", "AT-06"), required=True)
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-lab-network", action="store_true", help="allow the explicit isolated Pi address 192.168.10.1")
    parser.add_argument("--mode", choices=("attack", "benign"), default="attack")
    parser.add_argument("--delay-ms", type=int, default=0, help="declared deterministic inter-request delay")
    args = parser.parse_args(argv)
    parsed = urlparse(args.base_url)
    local = parsed.scheme == "http" and parsed.hostname in {"127.0.0.1", "localhost"}
    lab = args.allow_lab_network and parsed.scheme == "http" and parsed.hostname == "192.168.10.1"
    if not (local or lab):
        parser.error("runner accepts localhost or explicit lab host 192.168.10.1 with --allow-lab-network")
    if not 0 <= args.delay_ms <= 5000:
        parser.error("delay must be between 0 and 5000 milliseconds")
    global REQUEST_DELAY_MS
    REQUEST_DELAY_MS = args.delay_ms
    result = run(args.attack_id, args.base_url) if args.mode == "attack" else run_benign(args.attack_id, args.base_url)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({"attack_id": args.attack_id, "outcome": result["outcome"], "detected": result["attack_detected"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
