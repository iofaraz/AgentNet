# AgentNet — Remaining Work and Missing Implementations

This checklist reflects the verified state after the initial hardware collection and documentation
synchronization. It is a planning record; it does not authorize new traffic, actuation, retraining,
or changes to the software release.

## Completed hardware work

- [x] Pi gateway and ESP32 forwarding path verified on the isolated network.
- [x] Four read-only MCP profiles implemented and collected.
- [x] 24 valid benign MCP/HTTP hardware sessions across four collection runs.
- [x] Failed attempts preserved as excluded; no session or PCAP reuse.
- [x] Manifest, hashes, PCAP readability, packet/drop evidence, and audit metadata checked.
- [x] Hardware feature extraction: 24 rows × 65 numeric features, zero missing/duplicate rows.
- [x] Descriptive software/hardware shift screen with protocol-matched benign MCP/HTTP software data.
- [x] No-fit hardware model evaluation harness implemented.
- [x] Sequential offline hardware attack-boundary checks implemented and verified for the available
  gateway contract; unsupported A2A/exfiltration categories are explicitly not applicable.
- [x] Phase reports and roadmap synchronized with the verified hardware evidence.

## Remaining work by phase

### Phase 4 — Physical hardware testbed

- [ ] Optional: collect more benign hardware runs if stronger diversity or statistical power is
  required. Keep the existing IDs, PCAPs, run IDs, and software network untouched.
- [ ] Hardware A2A or additional physical sensors are not implemented; do not claim them from the
  current MCP/HTTP read-only evidence.

### Phase 5 — Benign traffic

- [ ] Optional: expand hardware benign profiles/runs. The current sample is preliminary and
  read-only; no actuation profile is included.

### Phase 6 — Controlled attacks

- [x] Offline deterministic checks implemented for applicable hardware boundaries: AT-01, AT-02,
  AT-03, AT-04, and authorization-only AT-07.
- [x] AT-05 and AT-06 verified as not applicable because the gateway has no external-recipient or
  A2A/agent-card operation.
- [x] Run the authorized loopback mock-capture sequence from AT-01 through AT-04 and AT-07. It
  created a separate Phase 6 manifest, capture log, outcome log, hashes, packet/drop evidence, and
  65-feature table.
- [x] Expand the authorized mock dataset to 50 independently executed sessions: 10 each for AT-01,
  AT-02, AT-03, AT-04, and authorization-denial-only AT-07, across 10 run IDs.
- [x] Validate the separate manifest, strict hardware audit, hashes, zero drops, outcome separation,
  and compatibility with the 80-column software feature schema.
- [ ] Live Pi/ESP32 attack traffic and physical-actuation validation remain intentionally excluded.
- [ ] The offline checks must not be described as hardware attack captures or attack recall evidence.

### Phase 7 — Dataset integration

- [ ] Decide whether a separately versioned hardware release is needed. The current generated
  hardware table is not merged into `agentnet-software-v1` and must remain separate.
- [ ] Preserve raw hardware PCAPs and generated labels outside git unless a deliberate artifact
  storage policy is approved.

### Phase 8 — Baseline scoring

- [ ] Obtain approved serialized software-trained model artifacts and their feature-name metadata.
- [ ] Run `scripts/evaluate_hardware_models.py` without fitting, grouped by complete collection run.
- [ ] Report only benign false-positive behavior; hardware recall cannot be measured without attacks.

### Phase 9 — Protocol/TLS scope

- [ ] Hardware TLS, A2A, and encrypted hardware evaluation are not implemented. They require a
  separately approved scope and must not alter the software HTTPS release.

### Phase 10 — Final evaluation and deliverables

- [ ] Complete hardware generalization scoring if model artifacts become available.
- [ ] Record limitations: benign-only hardware data, four hardware runs, profile/workflow mismatch,
  and no hardware attack recall.
- [ ] Finalize combined project report, presentation, and demonstration without overstating hardware
  evidence.

## Explicitly preserved constraints

- No changes to the existing software release dataset.
- No model retraining in the current hardware scope.
- No attack traffic, physical actuation, network reconfiguration, authentication changes, PCAP
  deletion, or session-ID reuse.
