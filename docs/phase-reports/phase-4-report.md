# AgentNet — Phase 4 Audit Report

## Phase name

Physical hardware network testbed — implementation and evidence audit

## Status

**Partially implemented; physical verification is blocked until the operator provides the connected
isolated testbed.** This report records repository evidence only. No hardware operation or network
configuration change was performed during this audit.

## Verified implementation

- `hardware_testbed/gateway.py` exposes `list_devices` and `read_sensor` as read-only MCP tools.
- `set_led` is operator-only and is not part of the benign collection profiles.
- `hardware_testbed/esp32.py` forwards authenticated HTTP requests to the ESP32.
- The firmware advertises `dht22-lab` as a simulated sensor and `led-lab` as the built-in LED.
- `hardware_testbed/audit.py` writes an append-only, permission-restricted JSONL audit trail.
- `hardware_testbed/sessions.py` reserves contract-shaped IDs, prevents known filename reuse,
  hashes completed captures, appends valid manifest rows, and records valid or excluded captures.
- `scripts/capture.py` verifies capture startup, filter acceptance, packet/drop counts, graceful
  shutdown, file existence, read-only preservation, and SHA-256 hashing.
- `hardware_testbed/client_demo.py` provides four read-only collection profiles: inventory, sensor,
  discovery, and repeat.

## Evidence not available in this checkout

- No `MCP-H-*` rows are present in `dataset/labels/manifest.csv`.
- `dataset/labels/hardware_capture_log.csv` is absent.
- No hardware PCAPs or processed hardware feature release are present.
- The historical claim of 11 valid sessions from `H-PILOT-01` cannot be independently verified here.
- Physical Pi/ESP32 connectivity, live addresses, packet visibility on `wlan0`, and gateway audit
  output require on-device verification.

## Safe completion procedure

After the operator confirms that Windows is connected to AgentNet-Lab Wi-Fi and USB tethering
simultaneously, and that the Pi and ESP32 are already connected to the isolated lab network:

1. Confirm the live ESP32 address and Pi `wlan0` address without changing routing.
2. Reserve a never-reused `MCP-H-*` session ID and PCAP filename.
3. Start capture on the Pi with `wlan0` and the filter `host <PI-LAN-IP> or host <ESP32-IP>`.
4. Wait until capture is confirmed active, then run exactly one read-only client profile.
5. Stop capture only after the client exits.
6. Verify packet count, zero drops, PCAP readability, SHA-256, and audit-log output.
7. Record the session with its collection-run ID and offset-aware timestamps. Record broken attempts as
   `excluded`; never delete or reuse their IDs or PCAPs.
8. Validate the shared manifest and keep collection runs separate.

The first useful preliminary design is three new collection runs, each containing one session of each
profile. This creates 12 new sessions while preserving run-level separation. Compare only against
protocol-matched benign software MCP/HTTP sessions, and split by complete collection run rather than
by row.

## Phase conclusion

The code-level hardware slice is present, but Phase 4 is not complete as a research phase because
physical communication and capture evidence are missing. The next execution must obtain that evidence;
it must not claim hardware generalization from the 11-session single-run historical statement alone.
