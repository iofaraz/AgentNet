# P3 Live Hardware Attack Readiness

P3 requires actual Pi–ESP32/A2A network traffic. The harness in `hardware_testbed.live_attacks` never falls back to loopback or offline mock traffic.

## Current live status

| Attack | Current status | Missing deployment |
|---|---|---|
| AT-01 | Blocked | Live tool-registry/discovery mutation profile on the Pi |
| AT-02 | Blocked | Live tool behavior/version transition profile |
| AT-03 | Blocked | Hardware LLM agent and instruction-bearing sensor/tool fixture |
| AT-04 | Real denial attempt supported | Viewer request to `set_led`; expected denial before ESP32 call |
| AT-05 | Blocked | Local allowlisted sink and hardware `send_message` tool |
| AT-06 | Blocked | Hardware A2A server, agent card, and requester |
| AT-07 | Real denial attempt supported | Viewer request to `set_led`; expected no physical state change |

AT-04 and AT-07 are actual network attack attempts when run against the Pi. Their expected attack outcome is `Failed`; the authorization control passes only if the viewer request is denied and no ESP32 actuation occurs. They must not be relabeled `Success` merely because packets were captured.

## Run a real denial attempt

Only after the Pi preflight passes and the capture is running:

```sh
export AGENTNET_MCP_URL=http://<PI-LAN-IP>:8000/mcp
export AGENTNET_VIEWER_TOKEN='<viewer-token>'
python scripts/run_hardware_attack.py \
  --attack-id AT-07 \
  --run-id H-AT07-PILOT-01 \
  --confirm I_UNDERSTAND_AGENTNET_LAB \
  --output dataset/processed/hardware/attacks/H-AT07-PILOT-01.json
```

The capture lifecycle, before/after device snapshots, audit log, and independent outcome review remain mandatory. The runner itself does not create a valid dataset manifest row because it cannot independently verify the capture and device state.

## Blocking condition found during implementation

From the current Windows host, TCP checks to `192.168.10.1:22`, `192.168.10.1:8000`, and `192.168.10.205:80` failed. Therefore no live attack was executed in this turn. The Pi must be reachable from the machine that runs the collector, or the commands must be run directly on the Pi.

The repository defaults now consistently use ESP32 `192.168.10.205`; confirm that address before collection.
