# AgentNet — Remaining Work and Missing Implementations

This checklist reflects the verified state after the initial hardware collection and documentation
synchronization. It is a planning record; it does not authorize new traffic, actuation, retraining,
or changes to the software release.

## Completed hardware work

- [x] Pi gateway and ESP32 forwarding path verified on the isolated network.
- [x] Four read-only MCP profiles implemented and collected.
- [x] 24 valid benign MCP/HTTP hardware sessions across four collection runs.
- [x] Two additional physical authorization-denial sessions in `H-DENY-01` (AT-04 and AT-07),
  both `Failed` attempts with zero physical actuation; these are not successful hardware attacks.
- [x] Failed attempts preserved as excluded; no session or PCAP reuse.
- [x] Manifest, hashes, PCAP readability, packet/drop evidence, and audit metadata checked.
- [x] Hardware feature extraction: 24 rows × 65 numeric features, zero missing/duplicate rows.
- [x] Descriptive software/hardware shift screen with protocol-matched benign MCP/HTTP software data.
- [x] No-fit hardware model evaluation harness implemented and run against four approved
  software-trained detector artifacts.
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
- [x] Live Pi/ESP32 denial-only evidence collected for AT-04 and AT-07; no operator token,
  ESP32 LED request, or physical actuation was used. These rows are `Failed` attempts.
- [ ] The offline checks must not be described as hardware attack captures or attack recall evidence.

### Phase 7 — Dataset integration

- [x] Decide on a separately versioned preliminary hardware artifact: `agentnet-hardware-preliminary-v1`.
  It remains separate from `agentnet-software-v1`, contains descriptive/validation data only,
  and is not a training release.
- [x] Synchronize the two verified physical denial-only rows and their hashes into the local
  hardware evidence inventory without changing software rows.
- [x] Build the reproducible `agentnet-hardware-preliminary-v1` inventory and run-group metadata
  with hash-checked captures, no raw PCAP copies in the artifact, and no model fitting.
- [x] Preserve raw hardware PCAPs outside the software release; new physical PCAPs remain
  uncommitted and are referenced by hash.

### Phase 8 — Baseline scoring

- [x] Approved serialized software-trained detector artifacts and feature-name metadata are present
  under `experiments/models/`.
- [x] Run `scripts/evaluate_hardware_models.py` without fitting, grouped by complete collection run.
- [x] Report only benign false-positive behavior; hardware recall cannot be measured without attacks.
- [x] Hardware evaluation status is `complete`; four models scored 24 benign hardware sessions.

### Phase 9 — Protocol/TLS scope

- [ ] Hardware TLS, A2A, and encrypted hardware evaluation are not implemented. They require a
  separately approved scope and must not alter the software HTTPS release.

### Phase 10 — Final evaluation and deliverables

- [x] Complete preliminary hardware false-positive scoring with the approved software artifacts.
- [ ] Record limitations: benign hardware data plus two denial-only attempts, five hardware runs,
  profile/workflow mismatch, and no hardware attack recall.
- [ ] Finalize combined project report, presentation, and demonstration without overstating hardware
  evidence.

## Explicitly preserved constraints

- No changes to the existing software release dataset.
- No model retraining in the current hardware scope.
- No successful attack execution, physical actuation, network reconfiguration, authentication
  changes, PCAP deletion, or session-ID reuse. The only live attack-labelled hardware evidence
  is authorization-denial attempts explicitly recorded as `Failed`.

## Current next task

Phase 10 final reporting is now the next implementable project task: consolidate the validated
software results, hardware false-positive table, run-group limitations, and unsupported hardware
scope into the final report/presentation/demo. Hardware TLS, A2A, new attacks, and retraining remain
out of scope.