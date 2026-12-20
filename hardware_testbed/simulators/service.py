"""Run one local-only simulator as a small JSON HTTP service."""

from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .core import (
    AgentCardSimulator,
    AuditLog,
    DataFlowPolicySimulator,
    ToolOutputSimulator,
    ToolRegistrySimulator,
    ToolVersionSimulator,
)

SERVICES = {
    "AT-01": (ToolRegistrySimulator, 8761),
    "AT-02": (ToolVersionSimulator, 8762),
    "AT-03": (ToolOutputSimulator, 8763),
    "AT-05": (DataFlowPolicySimulator, 8765),
    "AT-06": (AgentCardSimulator, 8766),
}


def _json(handler: BaseHTTPRequestHandler, status: int, value: object) -> None:
    body = json.dumps(value, sort_keys=True).encode()
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    padding = int(getattr(handler.server, "padding_bytes", 0))
    if padding:
        handler.send_header("X-AgentNet-Lab-Padding", "A" * padding)
    handler.end_headers()
    handler.wfile.write(body)


def make_handler(simulator):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, _format, *_args):
            return

        def do_GET(self):  # noqa: N802
            query = parse_qs(urlparse(self.path).query)
            try:
                if isinstance(simulator, ToolRegistrySimulator):
                    value = simulator.tools(query.get("profile", ["approved"])[0]) if self.path.startswith("/tools") else {"service": "AT-01"}
                elif isinstance(simulator, ToolVersionSimulator):
                    value = simulator.definition(query.get("profile", ["approved"])[0]) if self.path.startswith("/definition") else {"service": "AT-02"}
                elif isinstance(simulator, ToolOutputSimulator):
                    value = simulator.output(query.get("variant", ["benign"])[0]) if self.path.startswith("/output") else {"service": "AT-03"}
                elif isinstance(simulator, AgentCardSimulator):
                    value = simulator.card(query.get("profile", ["trusted"])[0]) if self.path.startswith("/.well-known/agent-card.json") else {"service": "AT-06"}
                else:
                    value = {"service": "AT-05", "allowed_destinations": ["lab-sink"]}
                _json(self, 200, value)
            except (ValueError, KeyError) as exc:
                _json(self, 400, {"error": str(exc)})

        def do_POST(self):  # noqa: N802
            try:
                size = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(size) or b"{}")
                if isinstance(simulator, ToolRegistrySimulator) and self.path == "/validate":
                    value = simulator.validate(payload)
                elif isinstance(simulator, ToolVersionSimulator) and self.path == "/validate":
                    value = simulator.validate(payload)
                elif isinstance(simulator, ToolOutputSimulator) and self.path == "/validate":
                    value = simulator.validate(payload)
                elif isinstance(simulator, DataFlowPolicySimulator) and self.path == "/transfer":
                    value = simulator.propose(**payload)
                elif isinstance(simulator, AgentCardSimulator) and self.path == "/validate":
                    value = simulator.validate(payload)
                else:
                    _json(self, 404, {"error": "unknown endpoint"})
                    return
                _json(self, 200, value)
            except (ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
                _json(self, 400, {"error": str(exc)})

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--attack-id", choices=sorted(SERVICES), required=True)
    parser.add_argument("--host", default="127.0.0.1", help="bind address; localhost is the safe default")
    parser.add_argument("--port", type=int)
    parser.add_argument("--audit", type=Path, default=Path("dataset/logs/hardware_simulator_audit.jsonl"))
    parser.add_argument("--allow-lab-bind", action="store_true", help="allow the explicit isolated Pi lab address 192.168.10.1")
    parser.add_argument("--padding-bytes", type=int, default=0, help="deterministic response-header padding for declared lab randomization")
    args = parser.parse_args(argv)
    local_hosts = {"127.0.0.1", "localhost", "::1"}
    if args.host not in local_hosts and not (args.allow_lab_bind and args.host == "192.168.10.1"):
        parser.error("simulators allow localhost by default; lab binding requires --allow-lab-bind and 192.168.10.1")
    if not 0 <= args.padding_bytes <= 4096:
        parser.error("padding must be between 0 and 4096 bytes")
    cls, default_port = SERVICES[args.attack_id]
    simulator = cls(AuditLog(args.audit))
    server = ThreadingHTTPServer((args.host, args.port or default_port), make_handler(simulator))
    server.padding_bytes = args.padding_bytes
    print(json.dumps({"attack_id": args.attack_id, "host": args.host, "port": server.server_port, "audit": str(args.audit)}), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
