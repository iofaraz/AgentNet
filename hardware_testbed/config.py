"""Environment based configuration for the hardware gateway.

Secrets are read from environment variables (a local .env file may be loaded
by the operator); no credentials are stored in this module.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


@dataclass(frozen=True)
class Settings:
    mcp_host: str = "0.0.0.0"
    mcp_port: int = 8000
    esp32_url: str = "http://192.168.10.20"
    esp32_token: str = ""
    operator_token: str = ""
    viewer_token: str = ""
    audit_log: str = "dataset/logs/hardware_device_audit.jsonl"
    request_timeout_s: float = 3.0

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            mcp_host=os.getenv("AGENTNET_MCP_HOST", "0.0.0.0"),
            mcp_port=_int_env("AGENTNET_MCP_PORT", 8000),
            esp32_url=os.getenv("AGENTNET_ESP32_URL", "http://192.168.10.20").rstrip("/"),
            esp32_token=os.getenv("AGENTNET_ESP32_TOKEN", ""),
            operator_token=os.getenv("AGENTNET_OPERATOR_TOKEN", ""),
            viewer_token=os.getenv("AGENTNET_VIEWER_TOKEN", ""),
            audit_log=os.getenv("AGENTNET_HARDWARE_AUDIT_LOG", "dataset/logs/hardware_device_audit.jsonl"),
            request_timeout_s=float(os.getenv("AGENTNET_DEVICE_TIMEOUT", "3.0")),
        )


def _int_env(name: str, default: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not 1 <= value <= 65535:
        raise ValueError(f"{name} must be between 1 and 65535")
    return value
