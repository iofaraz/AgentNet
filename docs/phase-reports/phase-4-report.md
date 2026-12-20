# AgentNet — Phase 4 Audit Report

## Phase name

Physical hardware network testbed — implementation and evidence audit

## Status

**Complete for the initial safe MCP/HTTP slice; broader hardware coverage remains optional.** The Pi gateway was reached at `192.168.10.1` on
`wlan0`, with the ESP32 endpoint at `192.168.10.205`. No network configuration or authentication
changes were made.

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

## Verified collection evidence

- The Pi authoritative log contains 26 valid and 9 excluded hardware attempts. The historical
  `H-PILOT-01` run contains 12 valid sessions (not 11); the new collection contains four valid
  profiles in each of `H-DIV-01`, `H-DIV-02`, and `H-DIV-03`.
- The profiles are inventory, sensor-only, discovery-then-sensor, and repeated sensor reads with
  varied intervals. They use only `list_devices` and `read_sensor`; no new `set_led` operation was
  performed.
- New valid captures are readable PCAPNG files with SHA-256 hashes and zero reported drops. The
  capture filter was `host 192.168.10.1 or host 192.168.10.205` on `wlan0`.
- Failed attempts were preserved and recorded as excluded, including the authentication-mismatch
  and client-startup attempts. No session ID or PCAP was reused.
- The Pi and local manifests validate with 12,738 sessions and zero errors or warnings. The local
  audit reports 26 valid and 9 excluded hardware rows. Strict packet-evidence mode still reports
  12 historical-row warnings because their old notes predate packet/drop fields; those notes were
  not rewritten. The two new denial-only rows have explicit packet/drop evidence and pass strict
  validation.
- A separate generated hardware feature table now exists under
  `dataset/processed/hardware/`; the checked-in software release remains unchanged. Working-copy
  PCAPs, labels, and generated feature tables remain uncommitted artifacts.

## Collection procedure implemented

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

The reproducible Windows procedure is `scripts/collect_hardware.ps1`. It obtains the existing Pi
viewer token in memory, reserves IDs on the Pi, starts `dumpcap` before each client profile, stops it
after the client exits, records offset-aware timestamps and run IDs, checks packet counts, hashes,
and readability, and validates the manifest after each run. It must only be run after the operator
confirms the Pi/ESP32 network is connected.

## Phase conclusion

The initial safe collection, artifact verification, feature extraction, and descriptive shift screen
are complete. Final hardware false-positive/generalization scoring remains pending because no
serialized software-trained model artifact is present; no retraining is performed in this phase.

## Feature extraction and shift-screen implementation

The next-phase tooling is now implemented:

- `scripts/extract_hardware_features.py` reuses the canonical extractor, checks the authoritative
  manifest/log and every PCAP hash, and writes a separate generated hardware table with the same
  65 numeric features as the software release.
- `scripts/evaluate_hardware_shift.py` compares only benign MCP/HTTP software sessions with the
  hardware table. It reports per-feature medians, IQRs, standardized mean differences, and
  collection-run summaries without fitting or retraining an IDS.
- The generated validation reports show 24 sessions, 65 numeric features, zero missing values, and
  zero duplicate feature rows. The software reference contains 1,929 benign MCP/HTTP sessions
  across 20 runs.
- The largest preliminary shifts are in packet-size and workflow features. These are descriptive
  domain differences and cannot establish attack detection, generalization, or causation with this
  sample size.

## Cross-environment model evaluation status

`scripts/evaluate_hardware_models.py` is implemented as a no-fit evaluator. It accepts serialized
software-trained estimators, verifies their declared numeric feature names, scores every hardware
row, and reports results grouped by collection run. The repository currently contains no serialized
estimators—only historical metrics and figures—so its executed result is **blocked**, not a model
score. Supplying an approved model artifact is required before hardware false-positive scoring can
be performed; retraining remains outside this phase.
