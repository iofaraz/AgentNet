# Separate hardware-simulator collection

The proposal requires labeled traffic from seven attack classes and a smaller
real-device set. The prior `dataset/` hardware rows are not reused for this
collection: they contain the earlier physical AT-04/AT-07 denial runs and
older offline/mock boundary scenarios.

Simulator-backed AT-01, AT-02, AT-03, AT-05 and AT-06 runs belong under:

```text
traffic/pcaps/hardware_simulator/
dataset/processed/hardware_simulator/
```

Each run must have a PCAP, runner JSON, simulator audit JSONL, and a row in
`dataset/processed/hardware_simulator/sessions.csv`. The row uses
`environment=HardwareSimulator`, `network_scope=lab_lan` for the captured
collection (localhost smoke tests use `loopback`),
`physical_actuation=false`, `external_transmission=false`, packet count,
capture-drop count and a SHA-256 hash. These labels
must never be copied into the main release manifest as physical ESP32 attacks.

The simulator runner sends only synthetic fixtures to localhost. A detected
poisoned definition, injected output, spoofed card, or denied exfiltration is
recorded as an attack attempt with `outcome=Failed`; no success implies that a
physical device was compromised.
