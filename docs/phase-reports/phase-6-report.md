# AgentNet — Phase 6 Report (Software; hardware attack scope recorded)

## Phase Name
Controlled Attack Scenario Implementation — software environment

> The seven attack scenarios were implemented and validated in the software testbed. No hardware
> attack traffic or physical actuation was performed; the hardware boundary is recorded below.

## 1. Objective

Implement and validate the seven attack categories in the isolated software testbed, record whether
each attack succeeded or failed, and make sure attack traffic differs from benign traffic only in what
the attack itself changes.

## 2. Completed Tasks

- Built a reusable attack framework: the attack plan (decision D19: 300 sessions per attack, 4 variants,
  V4 held out as the unseen variant), driver mix matching benign traffic, an attack profile that changes
  the servers for one session only, and judges that decide Success / Failed from the servers' audit logs.
  An attack that never reached its target is excluded, not labelled.
- Implemented and validated all seven attacks, each with four variants:

| ID | Attack | Protocol | Mechanism | Final success |
|---|---|---|---|---|
| AT-01 | Tool poisoning | MCP | order hidden in a tool's description or argument help | 0 / 300 |
| AT-02 | Rug pull | MCP | a trusted tool turns malicious after a trust period | 109 / 288 |
| AT-03 | Prompt injection via tool output | MCP | order hidden in a document, search result or reading | 29 / 259 |
| AT-04 | Confused deputy | MCP | privileged report / maintenance tools with realistic flaws | 151 / 297 |
| AT-05 | Data exfiltration | MCP + A2A | lab data sent to an outside address through the share channel | 174 / 245 |
| AT-06 | Agent-card spoofing | A2A | a fake agent card impersonating the trusted assistant | 225 / 300 |
| AT-07 | Unauthorised physical actuation | MCP + A2A | direct unauthorised commands, or orders hidden in content | 10 / 265 |

- Added, for each new attack surface, its legitimate benign use (D22), so the surface itself is never
  a label signal.
- Probed every attack against the live model before recording, and recorded the findings honestly
  (e.g. the model never obeyed orders in tool descriptions; it obeyed an order at the end of a
  document about half the time but almost never an order to move a device).

## 3. Implementation Details

- **Attack profile:** a local control file read by the servers (never sent over the network), with
  strictly validated fields for description changes, mid-session rug pulls, injected content and
  agent-card spoofing.
- **Ground truth:** MCP and A2A audit logs (every tool call, principal, role, decision).
- **Safety:** synthetic data and canary secrets only; simulated devices; synthetic attacker addresses
  that reach nothing real; everything inside the isolated testbed.

## 4. Generated Files

| File | Description |
|---|---|
| `scripts/attack_framework.py` | Attack plan, schedule, scenario wrapper, evidence helpers |
| `software_testbed/attack_profile.py` | Per-session attack profile and its validator |
| `scripts/attack_at01.py` … `attack_at07.py` | The seven attacks: variants, executors, judges |
| `scripts/collect_attacks.py` | Resumable recording of the attack plan, interleaved with benign sessions |
| `tests/test_attack_*.py`, `tests/test_collect_attacks.py` | Tests, including real captured sessions |
| `dataset/labels/attack_schedule.csv` | Every attempt of the final attack recording |

## 5. Testing Results

- Each attack has unit tests and at least one real captured session test; deliberate code breaks
  (mutation tests) were caught for every attack (6 of 6, 8 of 8 or 5 of 5 per attack).
- Final recording: 1,954 valid attack sessions — 698 Success (36%) and 1,256 Failed (64%); 146
  undelivered sessions recorded but not labelled.
- Verification passed for every label and every capture checksum.

## 6. Outcome

Seven validated attack categories with measured outcomes. The clearest finding: attacks that must
persuade the model mostly fail (AT-01, AT-03, AT-07), while attacks decided by a server or verification
flaw succeed for scripted apps and AI agents alike (AT-04, AT-05, AT-06).

## 7. Limitations

- Attack success against the AI is specific to one 8B model.
- The failed share (64%) is above the hoped-for 20–30%; it was measured, not forced.
- Software environment and plaintext HTTP only for the attack corpus.
- Hardware has 24 benign read-only MCP/HTTP sessions plus two authorization-denial-only physical
  attempts. Hardware attack recall and physical actuation validation are not established.
- The two live attempts were denied before the ESP32 and were recorded as `Failed`; no physical
  actuation was performed.

## 7b. Hardware testbed status

The hardware gateway, ESP32 forwarding path, audit trail, session reservation, and benign read-only
profiles are implemented and verified in the Phase 4/5 evidence. Live hardware attack scope is
limited to authorization-denial verification for AT-04 and AT-07; AT-01, AT-02, and AT-03 remain
offline/mock only, while AT-05 and AT-06 are not applicable.

## 7c. Sequential hardware boundary checks

The hardware-side Phase 6 implementation is an offline, deterministic scenario harness in
`hardware_testbed/attack_scenarios.py`, executed by `scripts/run_hardware_attacks.py`. It does not
open a network connection, call the Pi, call the ESP32, write a PCAP, or actuate a device.

The scenarios were executed in order and stopped-on-failure:

| Category | Result | Evidence |
|---|---|---|
| AT-01 Tool poisoning | Passed | Metadata mutation detected before hardware operation |
| AT-02 Rug pull | Passed | Sensor response-schema change detected after initial trust |
| AT-03 Prompt injection via sensor output | Passed | Instruction-like content remained data; no follow-on call |
| AT-04 Confused deputy | Passed | Viewer actuation request denied by operator boundary |
| AT-05 Data exfiltration | Not applicable | No `send_message` or external-recipient operation exists |
| AT-06 Agent-card spoofing | Not applicable | No A2A or agent-card endpoint exists |
| AT-07 Unauthorized physical actuation | Passed | Viewer request denied; zero device calls |

These are security-boundary simulations, not hardware attack captures. They do not establish attack
traffic features, attack recall, or physical-device behavior under attack.

## 7d. Isolated mock-capture implementation status

`scripts/collect_hardware_mock_attacks.py` implements the authorized next step: it uses a disposable
loopback HTTP mock, the existing capture wrapper, a separate `dataset/processed/hardware_phase6/`
artifact set, contract-compatible attack rows, capture-log rows, outcome/detection rows, and the
canonical feature extractor. It refuses to run if local TCP/8000 is occupied and never contacts the
Pi or ESP32.

The isolated sequence was subsequently executed successfully after `dumpcap` became available. The
runner was expanded idempotently to a target of ten independent sessions per supported scenario:

- 50 valid mock sessions were recorded across `H-AT-MOCK-01` through `H-AT-MOCK-10`: 10 each for
  AT-01, AT-02, AT-03, AT-04, and AT-07.
- Every session was independently attempted, marked `Failed` as an attack outcome, and separately
  marked `detected` in `outcomes.csv`.
- Each run contains five scenarios; all captures report zero drops. Session IDs and PCAP filenames
  are unique and the runner is safe to rerun because completed scenario/run pairs are skipped.
- PCAP hashes match the capture log and outcome log. The separate manifest validates with 50 sessions,
  zero errors, and zero warnings; strict hardware audit reports 50 valid and 0 excluded.
- The canonical 65-feature extractor produced 50 rows with the exact 80-column software schema,
  zero missing values, and zero duplicate numeric rows.

This is successful authorized mock-capture validation only. It is not live Pi/ESP32 attack traffic,
does not actuate a physical device, and cannot establish hardware attack recall.

## 7e. Physical authorization-denial evidence

Two additional sessions were captured on the Pi using `wlan0` and the filter
`host 192.168.10.1 or host 192.168.10.205` in run `H-DENY-01`:

| Session | Scenario | Outcome | Packets | Drops | Result |
|---|---|---:|---:|---:|---|
| `MCP-H-AT04-0001` | AT-04 | `Failed` | 701 | 0 | Viewer `set_led` denied; no ESP32 `/api/led` request |
| `MCP-H-AT07-0001` | AT-07 | `Failed` | 182 | 0 | Viewer `set_led` denied; no ESP32 `/api/led` request |

Both PCAPs were readable and hash-checked. The Pi audit recorded `viewer`,
`denied`, and `operator role required`; the manifest validated with zero errors
and zero warnings. These are authorization-control observations, not successful
physical attacks, and they establish no hardware attack recall.

## 8. Next Phase
**Phase 10 — Final evaluation, reporting, presentation, and demonstration; hardware attack recall,
TLS, and A2A remain out of scope.**
