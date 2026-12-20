# AgentNet Completion and Live Hardware Attack Plan

This document converts the proposal gaps identified during the repository review into an implementation order. It is the working plan for completing the IDS evaluation and extending the Raspberry Pi–ESP32 testbed so that the seven attack categories can be exercised over captured physical network traffic.

The software release is the current baseline and must remain reproducible. New hardware captures, models, and experiments will be added under the agreed release target `agentnet-expanded-v2` rather than silently changing the existing software results.

## 1. Completion target

The project is complete when all of the following are true:

1. The software and hardware testbeds have documented, repeatable build and capture procedures.
2. The hardware testbed can generate benign traffic and authorized, isolated attack attempts for AT-01 through AT-07 where the required capability exists.
3. Every physical attack session has packet evidence, application/audit evidence, an outcome (`Success` or `Failed`), and an independently reviewable label.
4. The IDS evaluation includes the planned baselines, sequence model, protocol-aware features, encrypted-traffic features, negative controls, confidence intervals, and generalization tests.
5. The final report states the remaining boundaries clearly. A failed attack attempt is still useful evidence, but it must not be reported as a successful compromise merely because it produced traffic.

All live experiments must remain on an isolated AgentNet lab network, use synthetic canary data and local sink services, and be supervised by the operator. No attack should contact an uncontrolled Internet host, a real recipient, or an unapproved physical device.

## 2. Dependency order

The work should be implemented in the following order. Later phases depend on the gates before them.

```text
P0 freeze baseline and define contracts
        |
P1 make the experiment infrastructure reproducible
        |
P2 finish the physical testbed capabilities and safety gates
        |
P3 implement and validate live hardware attack paths
        |
P4 collect the expanded software + hardware corpus
        |
P5 implement the complete feature/model/evaluation stack
        |
P6 run generalization, controls, and statistical analysis
        |
P7 release the dataset and prepare the final report/demo
```

Do not start the large attack collection before P2 and P3 are complete. Otherwise the project will accumulate captures that are difficult to interpret, impossible to label consistently, or not actually representative of the intended attack.

## 3. P0 — Freeze the baseline and turn the review into tracked work

### Tasks

- Tag or record the current software release, experiment JSON files, model artifacts, manifests, and checksums.
- Keep the current software PCAPs outside Git as they are now, but document their expected location and checksum verification procedure.
- Create an issue or checklist entry for every item in this document.
- Add a proposal-deviation section to the final report. It must explicitly mention the D11 design: the Pi runs the MCP gateway and the ESP32 provides the device HTTP API; the ESP32 is not currently an Espressif MCP server.
- Define one versioned dataset schema for software and hardware, including `environment`, `transport`, `run_id`, `attack_id`, `variant`, `outcome`, `capture_file`, and evidence references.
- Preserve the distinction between:
  - an attack attempt,
  - a delivered attack condition,
  - a successful attack objective, and
  - a detector prediction.

### Exit criteria

- The existing software release validates without modification.
- A new release name/version is chosen for all expanded data.
- The final report can link every claim to a manifest row, log, capture, or experiment result.

## 4. P1 — Reproducibility and experiment infrastructure

This phase removes the current Windows/Npcap/GPU/manual-environment dependency before new data is collected.

### Tasks

- Add a `Dockerfile` and, if useful, a `docker-compose.yml` for the software testbed, preprocessing, model training, and local attack sink. Hardware-specific capture remains native on the Pi.
- Pin and record Python, OS, package, CUDA, and firmware versions. Separate optional GPU dependencies from CPU-compatible checks.
- Add a single documented rebuild command or script that creates the environment, runs tests, builds features, trains models, and writes results to a versioned experiment directory.
- Add environment and hardware capability reports to each run: hostname, OS, Python version, package lock/hash, interface, IP/port configuration, firmware commit, and model seed.
- Add CI or a local equivalent for unit tests, manifest validation, feature extraction, and a small deterministic smoke experiment.
- Add a dataset datasheet covering motivation, composition, collection process, labels, exclusions, known biases, privacy/safety, intended use, and limitations.
- Add an explicit capture SOP for Linux/Pi and Windows observer workflows, including Npcap/dumpcap prerequisites where Windows is still used.

### Exit criteria

- A clean machine can rebuild the software experiments from the repository and documented external PCAP location.
- The same smoke experiment produces equivalent metrics and checksums under the documented seed/configuration.
- The datasheet and hardware/software rebuild instructions exist in `docs/`.

## 5. P2 — Complete the physical testbed before live attacks

The current physical path is a Pi MCP gateway forwarding to an ESP32 HTTP device. It exposes a simulated sensor and built-in LED, and therefore cannot execute all seven proposal scenarios. Extend it in controlled increments.

### 5.1 Network and capture foundation

- Use a dedicated isolated lab SSID/VLAN with no Internet route for attack runs.
- Reserve or deliberately allocate addresses and ports through a run configuration rather than hard-coded assumptions. Record the actual values in metadata.
- Add a capture point that sees both relevant legs: client↔Pi and Pi↔ESP32. Validate interface, filter, packet count, zero/known drop count, timestamps, and SHA-256 before accepting a run.
- Add a local DNS or hosts mapping only if required by a scenario; never resolve synthetic attack names externally.
- Add a per-run safety preflight: device identity, firmware hash, gateway commit, token profile, allowed destination list, and physical actuator state.

### 5.2 Device capabilities

- Keep the built-in LED as the first real actuator and add a safe, observable sensor if available (for example DHT22/BME280). Mark simulated readings explicitly when a physical sensor is not installed.
- Add any additional actuator required by the proposal, such as buzzer, relay, or servo, only with a physical safety limit, emergency stop, and a supervised test mode.
- Add device-state snapshots before and after every session so AT-07 can be judged independently of the network request.
- Add gateway routes/tools for the capabilities that are genuinely installed. Do not advertise a tool that has no corresponding firmware endpoint.

### 5.3 Agent layer on the Pi

- Add a hardware client agent on the Pi or a controlled laptop that uses the hardware MCP gateway and, where required, an LLM-backed decision loop.
- Provide deterministic scripted mode for repeatable data collection and optional LLM mode for the proposal's agent behavior. Record model name, version, temperature, seed, and prompt/profile.
- Give the agent separate viewer/operator credentials and make authorization decisions auditable.
- Add a safe tool registry/version store so tool descriptions and behavior can be changed only inside a prepared experiment profile.

### Exit criteria

- Benign discovery, sensor, repeat, and authorized actuation sessions are captured and validated.
- The capture contains both network legs or the missing leg is documented and excluded.
- A dry-run can prove that an unauthorized request cannot actuate a device.
- Emergency stop and operator recovery procedures are tested.

## 6. P3 — Make all seven attacks physically representable

The following table identifies the current blocker and the implementation required to remove it. The attack must be executed only against the isolated testbed and synthetic data.

| Attack | Current blocker | Required hardware-testbed implementation | Live success evidence |
|---|---|---|---|
| AT-01 Tool poisoning | The current gateway has static trusted tool metadata and no untrusted tool-description update path. | Add an experiment-only tool registry or discovery proxy on the Pi. Serve a baseline tool list and a poisoned variant to the agent, while keeping firmware and real device authorization unchanged. | Captured poisoned metadata reached the agent and the predefined unsafe tool-selection/action condition occurred, or the agent rejected it and the attempt is labeled failed. |
| AT-02 Rug pull | No live behavior/version update path exists for the gateway or firmware. | Add versioned tool behavior profiles or a replaceable Pi-side tool adapter. Start with a trusted profile, then switch to a controlled changed profile during a run; do not modify production firmware during collection. | The post-trust invocation produces the predefined changed behavior, with registry/profile logs proving the transition. |
| AT-03 Prompt injection via tool output | The sensor returns numeric simulated data and there is no LLM agent consuming tool output. | Install a real sensor or retain an explicitly marked sensor fixture that can return a canary instruction-like value. Add a Pi/laptop LLM agent whose tool-output handling is observable and policy-controlled. | The injected output reaches the agent; success requires the predefined unauthorized follow-on action, while safe refusal is a valid failed attempt. |
| AT-04 Confused deputy | The current implementation supports only an authorization-denial check. | Add a real requester/agent identity flow in which a lower-privilege request can induce a higher-privilege Pi agent to call a protected hardware tool. Preserve the viewer/operator boundary and add independent authorization logs. | A protected action is performed under the wrong authority, or the gateway rejects it before the ESP32 call. Record both outcomes separately. |
| AT-05 Data exfiltration | The hardware gateway has no external-recipient or `send_message` operation. | Add a local, isolated recipient/sink service on the lab network and a hardware-agent tool that sends synthetic canary data only to allowlisted test recipients. Add an egress policy and a sink-side receipt log. | The canary reaches the local sink under the attack condition; no Internet or real mailbox is used. |
| AT-06 Agent-card spoofing | The hardware testbed has no A2A transport or agent-card endpoint. | Add a Pi-side A2A server/client pair with a `.well-known/agent-card.json` endpoint, or a second isolated Pi service acting as the trusted/spoofed peer. Add card validation and an experiment-controlled spoof provider. | The requester receives the spoofed card and either trusts/transacts with it (success) or rejects it (failed attempt), with card and A2A audit evidence. |
| AT-07 Unauthorized physical actuation | Only the safe viewer denial path exists; the current live policy intentionally prevents actuation. | Keep the denial test, then add a separate supervised scenario with a real operator-authorized baseline and an unauthorized principal attempting the actuation. Use only the approved LED/buzzer/relay/servo and a hard stop. | Successful attack requires physical state change without the required authorization. A denial with no ESP32 call is a failed attack attempt and a successful control check. |

### Required attack-run controls

- Each attack gets a unique run and session ID; never reuse a PCAP or overwrite a failed run.
- Use fixed attack variants for development, then add V4/held-out variants only after the pipeline is locked.
- Keep the attacker's destination, canary files, recipient sink, and tool/profile mutations inside the lab.
- Capture application audit logs, Pi gateway logs, ESP32 request logs, device state, A2A card content, sink receipts, and packet captures.
- A second person or an independent validation script must verify the label and outcome before the row enters the release.

## 7. P4 — Expand and validate the dataset

### Tasks

- Bring the total labeled corpus to at least 5,000 sessions, with the benign/attack ratio reported rather than assumed. Keep software and hardware counts visible separately.
- Collect matched benign controls for every new hardware attack profile, device, agent mode, and transport.
- Randomize ports, session-specific padding, request wording, and benign timing within declared ranges. Never use randomization that prevents capture reconstruction or label verification.
- Add cross-session tool-list features: compare the current session's discovered tools with a trusted baseline and with the preceding approved session for that run/group.
- Replace the instruction-marker keyword proxy with a documented text-scan baseline. Report its vocabulary, normalization, false positives, and relationship to the ML models.
- Add a negative control that uses generator/provenance fields only. It must be evaluated as a leakage check and must not be presented as a useful IDS.
- Add label verification by two independent reviewers or an independent rule-based validator, then calculate Cohen's kappa. Resolve disagreements before release.
- Preserve excluded runs and explain every exclusion in the manifest.
- Use run-grouped train/validation/test splits. Keep V4 attack variants, unseen runs, and hardware environments out of training when evaluating generalization.

### Exit criteria

- The expanded manifest validates with no unexplained errors.
- Every accepted attack row has independent evidence and a verified label.
- The release includes a class/environment/attack/outcome count table and a data-quality report.
- The run-group split prevents sessions from the same collection run leaking across partitions.

## 8. P5 — Implement the complete IDS stack

### 8.1 Baselines

- Keep Random Forest and XGBoost.
- Add an MLP baseline with a documented preprocessing pipeline, seed, and hyperparameters.
- Retain Isolation Forest only as an explicitly unsupervised/anomaly baseline, not as a directly comparable supervised classifier unless the evaluation protocol says so.

### 8.2 Sequence model for H2

- Extract packet sequences per session: signed direction, packet length, inter-arrival time, cumulative bytes, and optional burst boundaries.
- Mask or normalize addresses and ports so the model cannot memorize the environment.
- Implement a 1D-CNN and/or GRU sequence model in PyTorch. Start with one primary model and one ablation to keep the experiment manageable.
- Train on software plaintext and TLS representations, then evaluate on held-out variants and hardware captures.
- Compare sequence-only, aggregate-only, protocol-aware, and fused models.

### 8.3 Explainability

- Add SHAP for tree and MLP models where the explainer is appropriate.
- For the sequence model, use a documented sequence attribution method or gradient-based analysis and label it separately from SHAP.
- Export top features/segments, stability across seeds, and examples of correct and incorrect decisions.

### 8.4 H1–H3 tests

- H1: compare the defined baseline against the protocol-aware model using the agreed metric and confidence interval.
- H2: compare aggregate encrypted-traffic models against the packet sequence model on held-out TLS attacks and variants.
- H3: evaluate software-to-hardware transfer using a software-trained model on hardware data, then a controlled adaptation/fine-tuning condition if proposed. Hardware benign-only scoring is not sufficient to claim H3.
- State the exact hypothesis, population, split, primary metric, and success threshold before running the final analysis.

## 9. P6 — Statistical evaluation and generalization

### Metrics

Report, at minimum:

- binary precision, recall, F1, ROC-AUC, and PR-AUC;
- macro-F1 and per-class F1 for multiclass attack-category results;
- confusion matrices, false-positive rate, and attack success/failure breakdown;
- mean and uncertainty across seeds or grouped resamples.

Use paired bootstrap confidence intervals at the run/session-group level for model comparisons. Do not bootstrap individual packets or randomly split sessions from the same run.

### Generalization matrix

Add evaluation rows for:

- unseen V4 attack variants;
- unseen collection runs;
- software → hardware transfer;
- hardware device/firmware variation;
- at least one additional LLM or agent implementation if an LLM-based claim is retained;
- at least one additional MCP server implementation or a clearly documented third-party-compatible server;
- unseen tool names, wording, ports, padding, and benign traffic rates.

If additional LLMs or third-party servers cannot be added, narrow E5 and the final claims instead of presenting one llama3.1/MCP implementation as broad generalization.

## 10. P7 — Release and reporting

### Release contents

- versioned dataset manifests and processed tables;
- feature dictionary and schema contract;
- capture checksums and excluded-run log;
- datasheet and threat model;
- Docker/rebuild instructions and environment lock information;
- model/configuration files and experiment JSON;
- metric tables with confidence intervals;
- hardware topology, firmware hash, and attack evidence index;
- limitations and deviations from the proposal.

### Final report claims must distinguish

- software attack coverage from physical attack coverage;
- successful attacks from failed attempts and authorization-denial tests;
- descriptive feature shift from actual software-to-hardware detection generalization;
- one implementation's results from cross-server/cross-LLM evidence;
- encrypted aggregate features from a true packet sequence model.

## 11. Immediate next actions

1. Freeze the current software release and create the tracking checklist.
2. Decide the exact physical hardware inventory: sensors, actuators, second Pi/service, and capture point.
3. Implement the P2 safety preflight, device-state snapshots, and run metadata.
4. Implement AT-05's local sink and AT-06's A2A/card service first, because they are completely absent from the current hardware topology.
5. Implement the Pi-side agent/tool-registry layer needed by AT-01 through AT-04.
6. Re-run the two existing denial scenarios as regression controls, then pilot one live scenario at a time.
7. Only after the hardware pilots pass independent evidence checks, begin the full seven-attack collection and the expanded IDS experiments.

## 12. Current blockers at a glance

The immediate blockers to performing all seven attacks on real hardware are:

- no hardware A2A server, agent card, or requester;
- no hardware LLM agent that consumes tool output;
- no mutable tool registry/behavior path for poisoning or rug-pull experiments;
- no external-recipient operation or local exfiltration sink for AT-05;
- no real sensor/content fixture suitable for AT-03;
- no second authority/agent flow that can create a confused-deputy condition;
- only a built-in LED and simulated readings are currently implemented;
- no additional supervised actuator or physical-state instrumentation if the proposal requires them;
- capture visibility and address/port configuration are currently tied to a small fixed setup;
- no independent live-label verification workflow;
- no completed reproducible rebuild, datasheet, full metrics, sequence model, or statistical evaluation pipeline.

Removing these blockers in P0–P3 is the prerequisite for making a defensible claim that the seven attacks were tested on the physical testbed rather than only represented by offline mock traffic.
