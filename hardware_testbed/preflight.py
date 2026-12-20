"""Fail-closed preflight checks for supervised live hardware collection."""

from __future__ import annotations

import argparse
import json
import shutil
import socket
from dataclasses import asdict, dataclass, field
from datetime import datetime
from ipaddress import ip_address, ip_network
from pathlib import Path
from urllib.parse import urlparse

from .config import Settings
from .device_state import snapshot

CONFIRMATION = "I_UNDERSTAND_AGENTNET_LAB"


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


@dataclass
class PreflightReport:
    schema_version: str = "agentnet-hardware-preflight-1"
    checked_at: str = ""
    status: str = "failed"
    checks: list[Check] = field(default_factory=list)
    state: dict | None = None

    @property
    def ok(self) -> bool:
        return self.status == "passed"


def _host(settings: Settings) -> str:
    parsed = urlparse(settings.esp32_url)
    if not parsed.hostname:
        raise ValueError("AGENTNET_ESP32_URL has no hostname")
    return parsed.hostname


def run(settings: Settings | None = None, *, confirmation: str = "", require_capture_tools: bool = True) -> PreflightReport:
    settings = settings or Settings.from_env()
    report = PreflightReport(checked_at=datetime.now().astimezone().isoformat(timespec="milliseconds"))

    def add(name: str, ok: bool, detail: str) -> None:
        report.checks.append(Check(name, ok, detail))

    add("operator_confirmation", confirmation == CONFIRMATION,
        "live lab confirmation accepted" if confirmation == CONFIRMATION else "missing required confirmation")
    try:
        lab = ip_network(settings.lab_cidr, strict=False)
        host = _host(settings)
        resolved = {ip_address(item[4][0]) for item in socket.getaddrinfo(host, None)}
        in_lab = bool(resolved) and all(address in lab for address in resolved)
        add("esp32_address_scope", in_lab, f"resolved={sorted(map(str, resolved))}; lab={lab}")
        add("expected_esp32_address", settings.expected_esp32_ip in {str(x) for x in resolved},
            f"expected={settings.expected_esp32_ip}")
    except Exception as exc:
        add("esp32_address_scope", False, f"address check failed: {type(exc).__name__}")
        add("expected_esp32_address", False, "address could not be checked")

    add("device_token_configured", bool(settings.esp32_token), "device token is configured" if settings.esp32_token else "missing device token")
    add("operator_token_configured", bool(settings.operator_token), "operator token is configured" if settings.operator_token else "missing operator token")
    add("viewer_token_configured", bool(settings.viewer_token), "viewer token is configured" if settings.viewer_token else "missing viewer token")

    if require_capture_tools:
        dumpcap = shutil.which("dumpcap")
        capinfos = shutil.which("capinfos")
        add("dumpcap_available", bool(dumpcap), dumpcap or "dumpcap not found")
        add("capinfos_available", bool(capinfos), capinfos or "capinfos not found")
    else:
        add("capture_tools", True, "capture-tool check disabled for read-only diagnostics")

    try:
        report.state = snapshot(settings)
        devices = report.state.get("devices", [])
        ids = {str(device.get("id")) for device in devices if isinstance(device, dict)}
        add("esp32_health", bool(report.state.get("health", {}).get("ok")), "health endpoint responded")
        add("required_device_ids", {"dht22-lab", "led-lab"}.issubset(ids), f"devices={sorted(ids)}")
    except Exception as exc:
        add("esp32_reachable", False, f"read-only device check failed: {type(exc).__name__}")

    report.status = "passed" if all(check.ok for check in report.checks) else "failed"
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, help="write JSON report to this path")
    parser.add_argument("--confirm", default="", help=f"must equal {CONFIRMATION}")
    parser.add_argument("--no-capture-tools", action="store_true", help="only for read-only diagnostics")
    args = parser.parse_args(argv)
    report = run(confirmation=args.confirm, require_capture_tools=not args.no_capture_tools)
    encoded = json.dumps({**asdict(report), "checks": [asdict(item) for item in report.checks]}, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded + "\n", encoding="utf-8")
    print(encoded)
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
