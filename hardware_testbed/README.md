# AgentNet hardware testbed (initial safe device slice)

This is a separate Raspberry Pi MCP gateway and ESP32 HTTP device endpoint. It
does not alter `software_testbed/`. The initial device actions are simulated
temperature/humidity readings and the ESP32 built-in LED only. No buzzer tool
is advertised because no buzzer is wired. `set_led` keeps the shared `color`
argument, but a single-color built-in LED cannot display it; the ESP32 reports
it as `color_requested` so logs do not imply the LED changed color.

## Structure

- `gateway.py`: LAN-configurable MCP Streamable HTTP server.
- `esp32.py`: standard-library HTTP adapter used by the Pi.
- `config.py`: environment configuration; tokens are never logged.
- `audit.py`: append-only, permission-restricted JSONL tool audit.
- `sessions.py`: shared-contract hardware IDs, manifest rows and capture log.
- `firmware/agentnet_esp32/agentnet_esp32.ino`: Arduino ESP32 firmware.

## ESP32 setup

1. Use an isolated 2.4 GHz lab Wi-Fi network. Give the ESP32 a reserved address
   (the verified lab endpoint is `192.168.10.205`).
2. Install Arduino ESP32 board support and ArduinoJson 7 in Arduino IDE.
3. Copy `firmware/agentnet_esp32/secrets.example.h` to `secrets.h`; set the
   Wi-Fi credentials and a long random `AGENTNET_DEVICE_TOKEN`. Never commit
   the resulting file.
4. Select the ESP32 board and upload `agentnet_esp32.ino`. Check the router's
   lease table for its address.

Endpoints require `X-AgentNet-Device-Token`: `GET /health`,
`GET /api/devices`, `GET /api/sensors/dht22-lab`, and `POST /api/led` with
`{"device_id":"led-lab","on":true,"color":"green"}`. The firmware
returns `simulated: true` for generated sensor readings. The LED response
reports the state written by the firmware; verify physical LED behavior on the
board before treating a capture as a successful physical actuation.

## Raspberry Pi gateway

From the repository root on a 64-bit Raspberry Pi OS install, create a venv and
install the project MCP dependency (`mcp==2.3.0`; use the project's resolved
`requirements.txt` if installing the complete software stack is intended).
Copy `.env.example` to `.env`, fill in the same ESP32 token and distinct
operator/viewer tokens, then load it in the shell:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install 'mcp==2.3.0'
cp hardware_testbed/.env.example hardware_testbed/.env
set -a
. hardware_testbed/.env
set +a
python -m hardware_testbed.gateway
```

The default MCP endpoint is `http://<PI-LAN-IP>:8000/mcp`. Permit TCP 8000 only
from the isolated lab subnet. The ESP32 token authenticates the device hop;
MCP callers need `Authorization: Bearer $AGENTNET_OPERATOR_TOKEN` to actuate
the LED. A viewer token can list and read devices; anonymous calls are denied. HTTP is
plaintext on the isolated test network; do not expose either endpoint to the
public internet.

## Client and capture demonstration

Run this client from the repository root on a laptop with network access to
the Pi; set `AGENTNET_MCP_URL` and `AGENTNET_OPERATOR_TOKEN` first. It calls:

```text
python -m hardware_testbed.client_demo
```

Start capture on the Pi or a mirrored/monitoring host before the client calls;
on Pi, `dumpcap -D` lists interfaces and `dumpcap -i wlan0 -f 'host <PI-LAN-IP> or host <ESP32-IP>' -w traffic/pcaps/mcp_benign_hardware_001.pcapng`
is an example (replace addresses/interface and stop with Ctrl+C after the
session). The capture point must see both relevant links for both legs to be
present. This capture command has no automatic session boundary; capture one
session per file.

The gateway writes actual tool responses and errors to
`dataset/logs/hardware_device_audit.jsonl`. Reserve a unique ID/name before
each capture:

```sh
python -m hardware_testbed.sessions reserve --protocol MCP --attack-id AT-00
```

Capture to the returned filename, then record it with the actual offset-aware
start and end times. For example:

```sh
python -m hardware_testbed.sessions record --session-id MCP-H-B0001 --protocol MCP --attack-id AT-00 --capture-file mcp_benign_hardware_001.pcapng --start-time 2026-12-14T10:00:00.000+05:00 --end-time 2026-12-14T10:00:15.000+05:00 --notes "Pi4 ESP32 simulated sensor and LED"
```

Valid records are appended to `dataset/labels/manifest.csv` using the shared
manifest validator and to `dataset/labels/hardware_capture_log.csv` with SHA-256.
Use `--status excluded --reason "..."` for broken captures. Never label an
attack successful without evidence from the device/audit trail.

Validate the manifest with:

```sh
python scripts/manifest.py validate dataset/labels/manifest.csv
```

The Pi/ESP32 MCP/HTTP path and read-only collection profiles have been physically
verified on the isolated lab network. The current evidence is limited to the
simulated sensor, the built-in LED boundary, and authorization-denial checks;
hardware A2A, TLS, additional sensors, and successful physical actuation remain
out of scope.

## P2 readiness gate

Before new physical collection, run the fail-closed preflight on the Pi:

```sh
python -m hardware_testbed.preflight \
  --confirm I_UNDERSTAND_AGENTNET_LAB \
  --output dataset/processed/hardware/preflight.json
```

It verifies the declared lab CIDR, expected ESP32 address, configured tokens,
`dumpcap`/`capinfos`, ESP32 health, and required device IDs. The deterministic
real-network MCP client can perform read-only smoke calls:

```sh
python -m hardware_testbed.agent list_devices --role viewer
python -m hardware_testbed.agent read_sensor --role viewer --args '{"sensor_id":"dht22-lab"}'
```

The collector stores before/after ESP32 state snapshots for every session. See
[`docs/p2-hardware-readiness.md`](../docs/p2-hardware-readiness.md) and
[`docs/p2-checklist.md`](../docs/p2-checklist.md) for the live hardware gate.
