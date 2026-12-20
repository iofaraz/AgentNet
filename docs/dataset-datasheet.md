# AgentNet Dataset Datasheet

**Status:** P1 draft for `agentnet-expanded-v2`

This datasheet documents the intended dataset and the current evidence boundary. It will be updated when the expanded live-hardware corpus is collected.

## Motivation and intended use

AgentNet is designed for defensive research into network-level intrusion detection for MCP and A2A agent communication. The dataset is intended for protocol-aware IDS research, encrypted-traffic analysis, reproducible feature engineering, and software-to-hardware evaluation.

It is not intended to represent Internet-wide attack prevalence, production safety, or the behavior of arbitrary MCP/A2A implementations.

## Composition

The baseline contains software plaintext and HTTPS releases plus a preliminary physical Pi–ESP32 hardware release. The working manifest also contains historical and excluded-run records. Counts must always be reported with their scope: release table, working manifest, environment, protocol, attack category, and outcome.

The expanded release target is `agentnet-expanded-v2`. Its final counts, class balance, hardware inventory, LLM/server variants, and attack-success distribution are not fixed until P2–P4 collection is complete.

## Collection process

Sessions are generated in controlled software and isolated hardware testbeds. Captures begin before the scenario and end after it. Each accepted session has a manifest row and supplemental evidence records. Attack variants, collection runs, environment, transport, timestamps, and outcomes are recorded.

Software PCAPs are stored outside Git. Hardware captures require a supervised physical testbed, a restricted capture filter, device-state verification, and an audit trail.

## Labels

- `label`: `Benign` or `Attack`.
- `attack_id`: `AT-00` for benign or `AT-01` through `AT-07`.
- `outcome`: `N/A` for benign; `Success` or `Failed` for attacks.
- `environment`: `Software` or `Hardware`.

An attack attempt is not automatically successful. `Success` requires the predefined attack objective and independent evidence. Failed attempts are retained when the capture is valid. Broken or undetermined captures are excluded with a recorded reason.

## Privacy and safety

No real credentials, secrets, recipients, or uncontrolled destinations are allowed. Synthetic canary data and local test sinks are used. Hardware attacks are confined to approved devices on an isolated lab network. Physical actuators require supervision and an emergency-stop procedure.

## Known limitations and biases

- The baseline uses a small number of software implementations and one primary LLM setup.
- Hardware currently uses a Pi gateway, ESP32 custom HTTP endpoint, simulated readings, and a built-in LED; this is not equivalent to an ESP32-native MCP implementation.
- Traffic generation may contain implementation-specific timing, message-size, and tool-selection patterns.
- The current hardware evidence does not support broad physical attack recall.
- Text/protocol features are unavailable or restricted under TLS.
- Run-grouped splits reduce leakage but can reduce the effective number of independent samples.
- Any claim about unseen LLMs, servers, or hardware must be supported by a corresponding held-out evaluation.

## Data quality and governance

The shared manifest is validated by `scripts/manifest.py`. Release artifacts have SHA-256 checksum files. The supplemental evidence index links captures, audit logs, device state, sink receipts, agent cards, label reviews, and detector outputs. Independent label verification and Cohen's kappa are required for the expanded release.

## Model-use restrictions

Bookkeeping and target fields such as session ID, run ID, capture filename, label, attack ID, outcome, and environment must not be model inputs. Raw IP addresses, ports, tokens, and user identities are also excluded to reduce shortcut learning and leakage.
