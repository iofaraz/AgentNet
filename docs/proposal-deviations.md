# Proposal Deviations and Scope Decisions

This record is maintained alongside the final report so proposal changes are visible rather than implied.

## D11 — Pi gateway / ESP32 device split

The implemented hardware design differs from the original proposal's wording. The Raspberry Pi runs the Python MCP gateway and forwards device operations over HTTP to the ESP32. The ESP32 currently exposes a custom REST API; it is not itself running Espressif's MCP SDK.

This was an agreed design change and is valid for the current hardware slice. It must be stated in the final report, hardware architecture, dataset metadata, and every claim about protocol coverage.

## Current physical scope

The current hardware implementation includes:

- Raspberry Pi MCP Streamable HTTP gateway;
- ESP32 custom HTTP device endpoint;
- simulated sensor readings;
- built-in LED endpoint;
- viewer/operator authorization boundary;
- physical benign captures and authorization-denial checks.

The following capabilities are not yet present and therefore cannot be claimed as live hardware evidence until implemented and independently validated:

- hardware A2A and agent-card service;
- LLM edge agent consuming tool output;
- mutable tool metadata/behavior path;
- local exfiltration recipient/sink operation;
- real sensor input suitable for AT-03, unless a controlled fixture is explicitly used;
- additional physical actuators beyond the installed and supervised devices.

Offline mock scenarios remain useful for software-contract and boundary testing, but they must not be described as successful physical attacks.
