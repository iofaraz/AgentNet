# P0 Completion Checklist

P0 freezes the current baseline, defines the evidence boundary, and creates the work tracking point for the remaining proposal gaps.

## Status

| Item | Status | Evidence/next action |
|---|---|---|
| Record current baseline commit and release scope | Done | [`p0-baseline.md`](p0-baseline.md) |
| Preserve existing software release | Done | Existing release directories and checksums remain unchanged |
| Define the expanded session/evidence schema | Done | [`session-evidence-schema.md`](session-evidence-schema.md) |
| Create evidence-index template | Done | [`../dataset/labels/evidence_index.csv`](../dataset/labels/evidence_index.csv) |
| Record proposal deviation D11 | Done | [`proposal-deviations.md`](proposal-deviations.md) |
| Track all remaining review gaps | Done | Section below |
| Obtain external software PCAP location/checksum access | Done | Local `AgentNet-software/` copy; 13,066 supplied checksums verified with zero mismatches |
| Create a formal Git tag for the baseline | Optional | Owner may tag commit `24b4430` after review |

## P1 status

P1 implementation is complete for the reproducible smoke workflow. See [`environment-and-rebuild.md`](environment-and-rebuild.md), [`dataset-datasheet.md`](dataset-datasheet.md), `Dockerfile`, `docker-compose.yml`, `scripts/environment_report.py`, and `scripts/rebuild.py`.

## Remaining implementation checklist

### Reproducibility and documentation

- [ ] Add Docker/Docker Compose or a documented equivalent for software experiments.
- [ ] Add dependency lock/version report and a clean rebuild command.
- [ ] Add the dataset datasheet.
- [ ] Add a reproducibility smoke test and record hardware/software environment metadata.

### Hardware capability

- [ ] Confirm the physical inventory: ESP32 boards, Pi devices, sensors, actuators, capture interface, and isolated network.
- [ ] Add safety preflight, device-state snapshots, and emergency-stop procedure.
- [ ] Add the Pi-side agent/LLM execution path.
- [ ] Add mutable tool registry/profile support for AT-01 and AT-02.
- [ ] Add a safe sensor/content fixture for AT-03.
- [ ] Add a second-identity confused-deputy path for AT-04.
- [ ] Add a local allowlisted exfiltration sink for AT-05.
- [ ] Add A2A server, agent card, and requester support for AT-06.
- [ ] Add supervised physical actuation and independent state verification for AT-07.

### Dataset and labels

- [ ] Define the next release name/version and target session counts.
- [ ] Collect matched benign controls for new attack profiles.
- [ ] Add randomized ports, padding, wording, and timing under recorded configurations.
- [ ] Add cross-session tool-list comparison features.
- [ ] Add text-scan baseline and generator-field negative control.
- [ ] Perform independent label review and calculate Cohen's kappa.
- [ ] Preserve run-grouped splits and held-out V4 variants.

### Models and evaluation

- [x] Add MLP baseline. (`scripts/p5_hardware_stack.py`; software plaintext + TLS in `models/p6.py`)
- [x] Add packet size/direction/timing sequence extraction. (`models/sequences.py`)
- [x] Add 1D-CNN and/or GRU model in PyTorch. (1D-CNN primary, GRU ablation, `models/p6.py`)
- [x] Add SHAP for supported models and sequence attribution for the neural model. (RF SHAP in `scripts/p5_hardware_stack.py`; gradient x input for the CNN in `experiments/p6/report.md`)
- [x] Add macro-F1, per-class F1, PR-AUC, confusion matrices, and false-positive rate. (`experiments/p6/report.md`)
- [x] Add paired run/group bootstrap confidence intervals. (2,000 run-group resamples, `models/p6.py`)
- [x] Pre-register and evaluate H1, H2, and H3. (`experiments/p6/preregistration.md`; H1 supported, H2 inconclusive, H3 not testable with current hardware attack data)
- [x] Test unseen LLM/server implementations or narrow E5 claims. (claims narrowed: one LLM, one MCP server, one A2A agent)

## P0 exit gate

P0 is complete when the baseline record, evidence schema, proposal-deviation record, and this checklist are reviewed by the project team; the next release name is agreed; and the external software PCAP location is available for a reproducibility run.
