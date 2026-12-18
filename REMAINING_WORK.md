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

- [ ] Hardware AT-01–AT-07 are not implemented. In particular, hardware AT-07/physical actuation
  remains intentionally excluded by the current safety scope. Software attack results must not be
  described as hardware attack validation.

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
