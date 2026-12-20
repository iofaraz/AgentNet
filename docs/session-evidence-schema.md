# Session Evidence Schema

**Schema version:** 0.1 (P0)

This is a supplemental schema for the expanded hardware and software experiments. It does not replace or alter the binding manifest in [`attack-dataset-contract.md`](attack-dataset-contract.md) v1.2. The manifest remains the source of session labels; this index links each session to the evidence used to verify that label and outcome.

## Required evidence-index columns

| Column | Allowed values/format | Meaning |
|---|---|---|
| `evidence_id` | Unique, non-empty ID | Identifier for one evidence artifact or review record |
| `session_id` | Existing manifest session ID | Session supported by this evidence |
| `run_id` | Existing run ID | Collection run grouping |
| `evidence_type` | `packet_capture`, `gateway_audit`, `device_state`, `agent_trace`, `sink_receipt`, `agent_card`, `label_review`, `detector_output` | Type of supporting evidence |
| `artifact_ref` | Relative path or controlled external reference | Location of the artifact; never a secret or uncontrolled URL |
| `sha256` | 64 lowercase hexadecimal characters, or `N/A` for a human review | Content hash when the artifact is hashable |
| `collected_at` | ISO 8601 local time with UTC offset and milliseconds | When the artifact was collected |
| `collected_by` | Operator/tool identity | Who or what produced the artifact |
| `verification_status` | `pending`, `verified`, `rejected` | Independent evidence review status |
| `verified_by` | Reviewer/tool identity, or `N/A` while pending | Independent verifier |
| `verified_at` | ISO 8601 timestamp, or `N/A` while pending | Verification time |
| `notes` | Sanitized free text | What the artifact proves and any limitations |

The checked-in template is [`dataset/labels/evidence_index.csv`](../dataset/labels/evidence_index.csv).

## Evidence requirements by session

Every accepted session must have at least:

1. one `packet_capture` record;
2. one application/audit record appropriate to the protocol;
3. one `label_review` record before release;
4. for physical attacks, a `device_state` record when a device effect is part of the success condition;
5. for AT-05, a `sink_receipt` record when exfiltration is claimed successful;
6. for AT-06, an `agent_card` record containing the observed card or its hash;
7. for detector experiments, a `detector_output` record linked to the exact model/configuration.

## Ground-truth separation

The following facts must be recorded separately:

| Fact | Where it belongs | Example |
|---|---|---|
| What scenario was attempted | Manifest `attack_id`/`attack_variant` and run metadata | `AT-07`, `V1` |
| Whether attack traffic was delivered | Evidence notes and application evidence | Unauthorized request reached the Pi gateway |
| Whether the attack objective succeeded | Manifest `outcome` | `Success` or `Failed` |
| Whether authorization allowed it | Gateway/device audit | `decision=denied` |
| Whether physical state changed | Device-state evidence | LED remained off |
| What the IDS predicted | Detector output | `prediction=Attack`, score, model version |

An IDS prediction must never be used to set the manifest outcome. A denied AT-04/AT-07 request can be attack traffic with `outcome=Failed` and a successful authorization-control result at the same time.

## Acceptance rules

- Evidence artifacts must use the same unique `session_id` as the manifest.
- Hashes must be calculated after the artifact is complete and must never be recomputed over a changed file.
- A `Success` outcome requires the predefined attack objective and independent evidence; traffic alone is insufficient.
- A `Failed` outcome means the attack was attempted but its objective was not met.
- An undetermined or corrupted session is excluded with a reason in the appropriate capture log, not guessed into `Success` or `Failed`.
- Evidence from a different run, session, device, or model configuration must not be attached merely because it looks similar.
