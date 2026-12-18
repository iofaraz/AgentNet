"""Small standard-library HTTP client for the ESP32 device firmware."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class DeviceError(RuntimeError):
    """The ESP32 did not complete the requested operation."""


class ESP32Client:
    def __init__(self, base_url: str, token: str, timeout_s: float = 3.0) -> None:
        if not base_url.startswith(("http://", "https://")):
            raise ValueError("ESP32 URL must use http:// or https://")
        if not token:
            raise ValueError("AGENTNET_ESP32_TOKEN must be configured")
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout_s = timeout_s

    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def list_devices(self) -> list[dict[str, Any]]:
        result = self._request("GET", "/api/devices")
        devices = result.get("devices")
        if not isinstance(devices, list):
            raise DeviceError("ESP32 returned an invalid device list")
        return devices

    def read_sensor(self, sensor_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/sensors/{_quote_segment(sensor_id)}")

    def set_led(self, device_id: str, on: bool, color: str) -> dict[str, Any]:
        return self._request("POST", "/api/led", {"device_id": device_id, "on": on, "color": color})

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"X-AgentNet-Device-Token": self.token, "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base_url + path, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=self.timeout_s) as response:
                result = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise DeviceError(f"ESP32 request {method} {path} failed: {type(exc).__name__}") from exc
        if not isinstance(result, dict) or result.get("ok") is False:
            detail = result.get("error", "invalid response") if isinstance(result, dict) else "invalid response"
            raise DeviceError(f"ESP32 rejected {method} {path}: {detail}")
        return result


def _quote_segment(value: str) -> str:
    from urllib.parse import quote

    return quote(value, safe="")
