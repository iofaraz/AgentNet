# P2 Checklist — Physical Testbed Readiness

## Software implementation

- [x] Fail-closed preflight command.
- [x] Explicit operator confirmation for live collection.
- [x] Lab-CIDR and expected-ESP32 address checks.
- [x] Device-token, viewer-token, and operator-token checks.
- [x] ESP32 health and required-device checks.
- [x] Read-only device-state snapshot command.
- [x] Deterministic real-network hardware MCP agent client.
- [x] Before/after state snapshots integrated into the benign collector.
- [x] Unit tests for preflight safety gates.
- [x] External software corpus remains ignored and is not involved in hardware collection.
- [x] Physical actuation requires both operator role and explicit safety environment gates.

## Operator/hardware gate

- [ ] Confirm the actual Pi IP, interface, SSH user, and ESP32 IP.
- [ ] Confirm ESP32 firmware hash and physical board identity.
- [ ] Confirm installed sensors and actuators.
- [ ] Test emergency stop and maximum safe actuation duration.
- [ ] Confirm isolated lab network has no uncontrolled Internet route.
- [ ] Run preflight on the Pi and archive the passed JSON report.
- [ ] Run one real benign read-only session with before/after snapshots.
- [ ] Independently inspect the PCAP, gateway audit, and ESP32 state.

## P2 exit condition

P2 is complete when the operator/hardware gate is checked off and one real benign Pi–ESP32 session passes the full capture and evidence audit. Only then should P3 implement live AT-01 through AT-07 paths.
