# AgentNet — Phase 9 Report (Software protocol/TLS work and hardware boundary)

## Status

Protocol-aware and HTTPS/network-level IDS work is implemented for the software testbed. The
hardware testbed provides benign MCP/HTTP traffic plus two authorization-denial-only physical
attempts. It does not provide successful hardware attack traffic or physical actuation evidence.

## Hardware status

- Hardware feature extraction uses the shared 65-feature contract.
- Hardware has no TLS capture or A2A traffic. Its two attack-labelled rows are denied attempts with
  `Failed` outcomes, not a physical-actuation dataset or attack-recall sample.
- The generated hardware shift screen is descriptive and does not claim encrypted-traffic or
  attack-detection performance.

Hardware TLS or attack experiments are not part of the current safe collection scope.
