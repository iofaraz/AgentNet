# P2 Hardware Readiness

P2 establishes the real-network safety and evidence layer for `agentnet-expanded-v2`. It does not classify offline mock scenarios as physical attacks. Live attack drivers belong to P3 and must use this layer.

## Implemented

- `hardware_testbed.preflight`: fail-closed lab, token, capture-tool, ESP32 reachability, health, and required-device checks.
- `hardware_testbed.device_state`: read-only before/after snapshots of ESP32 health and device state.
- `hardware_testbed.agent`: deterministic MCP client for the real Raspberry Pi gateway.
- `scripts/hardware_preflight.py`: command-line preflight entry point.
- `scripts/collect_hardware.ps1`: now requires explicit live confirmation, runs preflight, and stores state snapshots around each collection session.
- Unit tests for in-lab address enforcement and confirmation gating.

## Pi setup

On the Raspberry Pi, configure `hardware_testbed/.env` from `.env.example`. Verify the actual ESP32 address and change `AGENTNET_EXPECTED_ESP32_IP` if the reserved address differs. The Pi must have `dumpcap` and `capinfos` installed.

Run the preflight before any live collection:

```sh
cd /home/agentnet/AgentNet
set -a
. hardware_testbed/.env
set +a
python -m hardware_testbed.preflight \
  --confirm I_UNDERSTAND_AGENTNET_LAB \
  --output dataset/processed/hardware/preflight.json
```

The command must end with `"status": "passed"`. A failed preflight is a hard stop.

Read-only agent smoke call:

```sh
export AGENTNET_MCP_URL=http://<PI-LAN-IP>:8000/mcp
export AGENTNET_VIEWER_TOKEN='<viewer-token>'
python -m hardware_testbed.agent list_devices --role viewer
python -m hardware_testbed.agent read_sensor --role viewer --args '{"sensor_id":"dht22-lab"}'
```

The actuation allowlist requires the operator role, but P2 does not enable physical actuation by default. Do not set `AGENTNET_ALLOW_PHYSICAL_ACTUATION=1` until the approved actuator, emergency stop, and state-verification procedure are documented.

## Collection changes

The existing benign collector now requires:

```powershell
.\scripts\collect_hardware.ps1 -LiveConfirm I_UNDERSTAND_AGENTNET_LAB
```

For every session it stores a preflight report, `state/<session-id>/before.json`, `state/<session-id>/after.json`, the capture and capture-log row, and state/preflight references in the session notes.

The collector still uses read-only profiles by default. These are real Pi–ESP32 network sessions, not loopback mocks.

## Information required before P3 live attacks

The software foundation is complete, but the following physical facts must be confirmed before implementing and running live attack drivers:

1. Exact Raspberry Pi LAN IP, interface name, and SSH user.
2. Exact ESP32 IP, firmware hash, and whether it is the board intended for controlled experiments.
3. Installed sensors and actuators. Currently the repository only knows about the simulated sensor and built-in LED.
4. Whether a second Pi or isolated service is available for the A2A agent-card and local exfiltration-sink paths.
5. Whether Ollama or another approved LLM runtime is available on the Pi/laptop for AT-03.
6. The physical emergency-stop procedure and the maximum safe actuation duration.

No real attack driver should invent these values. Once confirmed, P3 will add one live scenario at a time and require packet, audit, device-state, and independent label evidence for each result.
