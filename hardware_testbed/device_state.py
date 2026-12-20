"""Read-only ESP32 state snapshots for hardware experiment evidence."""

from __future__ import annotations

import json
import socket
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import Settings
from .esp32 import ESP32Client


def snapshot(settings: Settings | None = None) -> dict[str, Any]:
    """Collect a non-mutating health/device snapshot from the real ESP32."""
    settings = settings or Settings.from_env()
    client = ESP32Client(settings.esp32_url, settings.esp32_token, settings.request_timeout_s)
    host = settings.esp32_url.split("//", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    return {
        "schema_version": "agentnet-hardware-state-1",
        "captured_at": datetime.now().astimezone().isoformat(timespec="milliseconds"),
        "device_url_host": host,
        "resolved_addresses": sorted({item[4][0] for item in socket.getaddrinfo(host, None)}),
        "health": client.health(),
        "devices": client.list_devices(),
    }


def write_snapshot(path: str | Path, settings: Settings | None = None) -> dict[str, Any]:
    result = snapshot(settings)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, indent=2, ensure_ascii=True) + "\n", encoding="utf-8")
    return result


def main(argv: list[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    result = write_snapshot(args.output)
    print(json.dumps(result, indent=2, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
