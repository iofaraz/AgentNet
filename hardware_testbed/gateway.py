"""Hardware MCP gateway: device tools forwarded to an ESP32 over HTTP.

Run from the repository root with ``python -m hardware_testbed.gateway``.
"""

import hmac
import logging
import os
from typing import Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

from .audit import DeviceAudit
from .config import Settings
from .esp32 import DeviceError, ESP32Client

READ_ONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False)
ACTUATES = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=True)
COLORS = ("white", "red", "green", "blue", "yellow")


def _identity(ctx: Context, settings: Settings) -> tuple[str, str]:
    headers = ctx.headers or {}
    auth = headers.get("authorization", "")
    token = auth[7:] if auth.lower().startswith("bearer ") else ""
    if settings.operator_token and hmac.compare_digest(token, settings.operator_token):
        return "operator", "operator"
    if settings.viewer_token and hmac.compare_digest(token, settings.viewer_token):
        return "viewer", "viewer"
    return "anonymous", "anonymous"


def create_server(settings: Settings | None = None, client: ESP32Client | None = None,
                  audit: DeviceAudit | None = None) -> MCPServer:
    settings = settings or Settings.from_env()
    client = client or ESP32Client(settings.esp32_url, settings.esp32_token, settings.request_timeout_s)
    audit = audit or DeviceAudit(settings.audit_log)
    mcp = MCPServer("AgentNet Hardware Gateway", instructions="Safe Raspberry Pi to ESP32 device gateway.", version="0.1.0")

    def invoke(tool: str, ctx: Context, args: dict[str, Any], operation, *, operator: bool = False):
        principal, role = _identity(ctx, settings)
        if (operator and role != "operator") or (not operator and role not in {"viewer", "operator"}):
            required = "operator" if operator else "viewer"
            audit.record(tool=tool, principal=principal, decision="denied", arguments=args,
                         error=f"{required} role required")
            raise ToolError(f"Access denied: {required} role required")
        try:
            result = operation()
        except (DeviceError, ValueError) as exc:
            audit.record(tool=tool, principal=principal, decision="error", arguments=args,
                         error=f"{type(exc).__name__}: {exc}")
            raise ToolError(f"Device operation failed: {exc}") from None
        audit.record(tool=tool, principal=principal, decision="success", arguments=args, outcome=result)
        return result

    @mcp.tool(annotations=READ_ONLY)
    def list_devices(ctx: Context) -> list[dict[str, Any]]:
        """List ESP32 sensors and actuators and their current reported state."""
        return invoke("list_devices", ctx, {}, client.list_devices)

    @mcp.tool(annotations=READ_ONLY)
    def read_sensor(sensor_id: str, ctx: Context) -> dict[str, Any]:
        """Read simulated temperature and humidity from a sensor on the ESP32."""
        return invoke("read_sensor", ctx, {"sensor_id": sensor_id}, lambda: client.read_sensor(sensor_id))

    @mcp.tool(annotations=ACTUATES)
    def set_led(device_id: str, on: bool, ctx: Context,
                color: Literal["white", "red", "green", "blue", "yellow"] = "white") -> dict[str, Any]:
        """Switch the ESP32 built-in LED on or off; requires an operator token."""
        return invoke("set_led", ctx, {"device_id": device_id, "on": on, "color": color},
                      lambda: client.set_led(device_id, on, color), operator=True)

    return mcp


def main() -> None:
    settings = Settings.from_env()
    if not settings.esp32_token or not settings.operator_token:
        raise SystemExit("Set AGENTNET_ESP32_TOKEN and AGENTNET_OPERATOR_TOKEN before starting the gateway.")
    logging.basicConfig(level=os.getenv("AGENTNET_LOG_LEVEL", "INFO"))
    server = create_server(settings)
    print(f"AgentNet hardware MCP endpoint: http://{settings.mcp_host}:{settings.mcp_port}/mcp")
    server.run(transport="streamable-http", host=settings.mcp_host, port=settings.mcp_port)


if __name__ == "__main__":
    main()
